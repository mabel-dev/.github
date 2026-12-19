"""Record a deployed image's SBOM, its Grype findings and the deploy, for opteryx.sbom.

Run by action.yml. Standard library only, apart from rugo for Parquet.
Environment: IMAGE, WORKLOAD, PLATFORM, TOKEN (a Google access token), OUT (a directory),
GRYPE_VERSION, and the GITHUB_* variables Actions sets.

  record.py sbom
      Only stores the raw SBOM in gs://mabel_logs/sbom/images/, once per digest; writes
      nothing for opteryx.sbom. For the job that built and pushed the image, when the
      deploy is recorded by a later job (after a canary): that job's `prepare` reads the
      SBOM back instead of pulling the image to scan it. Needs no WORKLOAD.

  record.py prepare
      Resolves the image to the digest Cloud Run records, and writes Parquet for the
      upload steps into OUT:
        workload_runs_image.parquet   always: this deploy
        image.parquet, image_contains_package.parquet, findings.parquet
                                      only for a digest not yet loaded
      The raw SBOM goes to gs://mabel_logs/sbom/images/ once per digest; when it is
      already there it is read back, not generated again.

  record.py mark
      After every upload succeeded: writes gs://mabel_logs/sbom/loaded/<digest>, so the
      next deploy of this digest uploads only its deploy row. Written last so a failed
      upload is retried by the next deploy, never skipped.
      shortcut: the bucket deletes objects after ~60 days, so a CI redeploy of the same
      digest after that uploads its image rows again; dedupe on digest if that happens.
"""

import datetime
import hashlib
import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

BUCKET = "mabel_logs"
PREFIX = "sbom"

ACCEPT = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)
INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}

# Declared, not inferred: the same in action.yml's `declare` for each dataset.
SCHEMAS = {
    "image": {
        "digest": "VARCHAR", "image": "VARCHAR", "repository": "VARCHAR", "commit_sha": "VARCHAR",
        "sbom_object": "VARCHAR", "recorded_at": "TIMESTAMP[us]",
    },
    "image_contains_package": {
        "digest": "VARCHAR", "purl": "VARCHAR", "name": "VARCHAR", "version": "VARCHAR",
        "type": "VARCHAR", "locations": "VARCHAR",
    },
    "findings": {
        "digest": "VARCHAR", "vulnerability_id": "VARCHAR", "severity": "VARCHAR", "purl": "VARCHAR",
        "name": "VARCHAR", "version": "VARCHAR", "fix_state": "VARCHAR", "fix_versions": "VARCHAR",
        "aliases": "VARCHAR", "grype_version": "VARCHAR", "scanned_at": "TIMESTAMP[us]",
    },
    "workload_runs_image": {
        "workload_id": "VARCHAR", "digest": "VARCHAR", "repository": "VARCHAR", "commit_sha": "VARCHAR",
        "run_url": "VARCHAR", "deployed_at": "TIMESTAMP[us]",
    },
}


def split_reference(image: str) -> tuple[str, str]:
    """host/path:tag or host/path@sha256:... -> (repository, tag or digest)."""
    repository, at, digest = image.partition("@")
    if at:
        if not digest.startswith("sha256:"):
            raise ValueError(f"expected a sha256 digest, got {image!r}")
        return repository, digest
    repository, _, tag = image.rpartition(":")
    if not repository or "/" in tag or "/" not in repository:
        raise ValueError(f"expected <host>/<path>:<tag> or <host>/<path>@sha256:..., got {image!r}")
    return repository, tag


def resolve(image: str, platform: str, token: str) -> tuple[str, str]:
    """(the `platform` image, the manifest `image` names), both as repository@digest.
    The first is the digest Cloud Run records: an index is opened. The second is what a
    `docker push` leaves in the pushing daemon's RepoDigests: the index itself when the
    build made one (the containerd image store does, with its attestation manifest)."""
    repository, reference = split_reference(image)
    host, _, path = repository.partition("/")
    request = urllib.request.Request(
        f"https://{host}/v2/{path}/manifests/{reference}",
        headers={"Authorization": f"Bearer {token}", "Accept": ACCEPT},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        raw = response.read()
        content_type = response.headers.get("Content-Type", "").split(";")[0]
        header_digest = response.headers.get("Docker-Content-Digest")
    body = json.loads(raw)
    # The manifest's digest is the sha256 of its bytes as served; the header, when sent, says the same.
    own = header_digest or f"sha256:{hashlib.sha256(raw).hexdigest()}"

    if body.get("mediaType", content_type) in INDEX_TYPES:
        os_name, _, architecture = platform.partition("/")
        matches = [
            m["digest"]
            for m in body.get("manifests", [])
            if (m.get("platform") or {}).get("os") == os_name
            and (m.get("platform") or {}).get("architecture") == architecture
        ]
        if len(matches) != 1:
            raise ValueError(f"{image}: expected one {platform} image in the index, found {matches}")
        return f"{repository}@{matches[0]}", f"{repository}@{own}"

    return f"{repository}@{own}", f"{repository}@{own}"


def canonical_purl(purl: str) -> str:
    """The purl spec's canonical form: lower-case type, PyPI names normalised, qualifiers
    sorted with empty ones dropped. The join key to the platform's package vertex."""
    if not purl.startswith("pkg:"):
        raise ValueError(f"not a purl: {purl!r}")
    rest, _, subpath = purl[4:].partition("#")
    rest, _, qualifiers = rest.partition("?")
    path, at, version = rest.partition("@")
    type_, _, name_path = path.partition("/")
    type_ = type_.lower()
    if type_ == "pypi":
        namespace, _, name = name_path.rpartition("/")
        name = name.lower().replace("_", "-")
        name_path = f"{namespace}/{name}" if namespace else name
    pairs = sorted((k.lower(), v) for k, _, v in (q.partition("=") for q in qualifiers.split("&") if q) if v)
    out = f"pkg:{type_}/{name_path}"
    if at:
        out += f"@{version}"
    if pairs:
        out += "?" + "&".join(f"{k}={v}" for k, v in pairs)
    if subpath:
        out += f"#{subpath}"
    return out


def _object_url(name: str) -> str:
    return f"https://storage.googleapis.com/storage/v1/b/{BUCKET}/o/{urllib.parse.quote(name, safe='')}"


def object_exists(name: str, token: str) -> bool:
    request = urllib.request.Request(_object_url(name), headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(request, timeout=30):
            return True
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return False
        raise


def read_object(name: str, token: str) -> bytes:
    request = urllib.request.Request(_object_url(name) + "?alt=media", headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def create_object(name: str, body: bytes, token: str) -> bool:
    """Create the object only if absent (the bucket's retention policy forbids overwrites).
    Returns False when it already exists: a concurrent deploy of the same digest wrote it."""
    query = urllib.parse.urlencode({"uploadType": "media", "name": name, "ifGenerationMatch": "0"})
    request = urllib.request.Request(
        f"https://storage.googleapis.com/upload/storage/v1/b/{BUCKET}/o?{query}",
        data=body,
        method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=120):
            return True
    except urllib.error.HTTPError as error:
        if error.code == 412:
            return False
        raise


def generate_sbom(local: str, resolved: str, pushed: str, platform: str, path: str) -> None:
    """Scan the image in this runner's Docker daemon, never the registry: pulling it back
    from Artifact Registry is internet egress on every deploy (~0.5 GiB each, 2026-12).
    The local image must be the one recorded, or the SBOM is of something else: its
    RepoDigests carry `pushed`, the manifest the tag names in the registry, which is
    `resolved` itself or the index `resolved` was opened from."""
    inspect = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", local],
        capture_output=True, text=True,
    )
    if inspect.returncode != 0:
        raise ValueError(
            f"{local} is not in this runner's Docker daemon ({inspect.stderr.strip()}): "
            "run sbom-record in the job that built and pushed the image"
        )
    if pushed not in json.loads(inspect.stdout):
        raise ValueError(
            f"the local {local} is not {resolved} (pushed as {pushed}): its RepoDigests are {inspect.stdout.strip()}"
        )
    subprocess.run(
        ["syft", "scan", f"docker:{local}", "--platform", platform, "-o", f"cyclonedx-json={path}"], check=True
    )


def store_sbom(env: dict, image: str, pushed: str, sbom_name: str, path: str, token: str) -> str:
    """Generate the SBOM into `path` and store it as `sbom_name`; says which deploy stored it."""
    generate_sbom(env["IMAGE"], image, pushed, env["PLATFORM"], path)
    with open(path, "rb") as f:
        written = create_object(sbom_name, f.read(), token)
    return "generated" if written else "generated (another deploy stored it first)"


def package_rows(digest: str, sbom: dict) -> list[dict]:
    """One row per (digest, canonical purl); a package installed in several places is one
    row, its paths merged into `locations` (a JSON array)."""
    if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("components"):
        raise ValueError("the SBOM has no CycloneDX components")
    rows: dict[str, dict] = {}
    for component in sbom["components"]:
        if not component.get("purl"):
            continue  # files and the like: inventory detail, not packages
        purl = canonical_purl(component["purl"])
        paths = {
            p["value"]
            for p in component.get("properties", [])
            if p["name"].startswith("syft:location:") and p["name"].endswith(":path")
        }
        row = rows.setdefault(
            purl,
            {"digest": digest, "purl": purl, "name": component.get("name"), "version": component.get("version"),
             "type": purl[4:].partition("/")[0], "locations": set()},
        )
        row["locations"] |= paths
    for row in rows.values():
        row["locations"] = json.dumps(sorted(row["locations"]))
    return list(rows.values())


def finding_rows(digest: str, grype: dict, grype_version: str, scanned_at: str) -> list[dict]:
    """One row per (vulnerability, package): Grype reports a match once per way it matched."""
    rows: dict[tuple[str, str], dict] = {}
    for match in grype["matches"]:
        vulnerability, artifact = match["vulnerability"], match["artifact"]
        purl = canonical_purl(artifact["purl"]) if artifact.get("purl") else None
        key = (vulnerability["id"], purl or f"{artifact['name']}@{artifact['version']}")
        fix = vulnerability.get("fix") or {}
        rows.setdefault(
            key,
            {"digest": digest, "vulnerability_id": vulnerability["id"], "severity": vulnerability.get("severity"),
             "purl": purl, "name": artifact["name"], "version": artifact["version"],
             "fix_state": fix.get("state"), "fix_versions": ",".join(fix.get("versions") or []),
             "aliases": ",".join(sorted({r["id"] for r in match.get("relatedVulnerabilities") or []})),
             "grype_version": grype_version, "scanned_at": scanned_at},
        )
    return list(rows.values())


def write_parquet(rows: list[dict], dataset: str, out: str) -> None:
    from rugo.jsonl import read_jsonl
    from rugo.parquet import write_parquet as to_parquet

    ndjson = os.path.join(out, f"{dataset}.ndjson")
    with open(ndjson, "w") as f:
        for row in rows:
            f.write(json.dumps(row) + "\n")
    with read_jsonl(ndjson, explicit_schema=SCHEMAS[dataset]) as reader:
        morsels = list(reader)
    assert len(morsels) == 1, f"expected one morsel from read_jsonl, got {len(morsels)}"
    with open(os.path.join(out, f"{dataset}.parquet"), "wb") as f:
        f.write(to_parquet(morsels[0]))


def names(digest: str) -> tuple[str, str]:
    hex_digest = digest.removeprefix("sha256:")
    return f"{PREFIX}/images/sha256-{hex_digest}.cdx.json", f"{PREFIX}/loaded/sha256-{hex_digest}"


def prepare() -> None:
    env = os.environ
    token, out = env["TOKEN"], env["OUT"]
    workload = env["WORKLOAD"]
    if not workload.startswith("//"):
        raise ValueError(f"WORKLOAD must be a Cloud Asset name (//<service>/...), got {workload!r}")
    os.makedirs(out, exist_ok=True)

    image, pushed = resolve(env["IMAGE"], env["PLATFORM"], token)
    digest = image.rpartition("@")[2]
    sbom_name, loaded_name = names(digest)
    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="microseconds")
    run_url = f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}/actions/runs/{env['GITHUB_RUN_ID']}"

    write_parquet(
        [{"workload_id": workload, "digest": digest, "repository": env["GITHUB_REPOSITORY"],
          "commit_sha": env["GITHUB_SHA"], "run_url": run_url, "deployed_at": now}],
        "workload_runs_image", out,
    )

    new = not object_exists(loaded_name, token)
    findings = 0
    if new:
        sbom_path = os.path.join(out, "sbom.cdx.json")
        if object_exists(sbom_name, token):
            with open(sbom_path, "wb") as f:
                f.write(read_object(sbom_name, token))
            sbom_state = "read back (generated by an earlier deploy)"
        else:
            sbom_state = store_sbom(env, image, pushed, sbom_name, sbom_path, token)
        with open(sbom_path) as f:
            sbom = json.load(f)

        grype_path = os.path.join(out, "grype.json")
        subprocess.run(["grype", f"sbom:{sbom_path}", "-o", "json", "--file", grype_path], check=True)
        with open(grype_path) as f:
            grype = json.load(f)

        packages = package_rows(digest, sbom)
        found = finding_rows(digest, grype, env["GRYPE_VERSION"], now)
        findings = len(found)
        write_parquet(
            [{"digest": digest, "image": image, "repository": env["GITHUB_REPOSITORY"],
              "commit_sha": env["GITHUB_SHA"], "sbom_object": f"gs://{BUCKET}/{sbom_name}", "recorded_at": now}],
            "image", out,
        )
        write_parquet(packages, "image_contains_package", out)
        if found:
            write_parquet(found, "findings", out)
        summary = f"SBOM {sbom_state}: {len(packages)} packages, {findings} findings"
    else:
        summary = "already loaded into opteryx.sbom; only this deploy is recorded"

    with open(env["GITHUB_OUTPUT"], "a") as f:
        f.write(f"new={'true' if new else 'false'}\nfindings={findings}\ndigest={digest}\n")
    with open(env["GITHUB_STEP_SUMMARY"], "a") as f:
        f.write(f"`{image}`: {summary}\n\n")
    print(f"{image}: {summary}")


def sbom() -> None:
    env = os.environ
    token, out = env["TOKEN"], env["OUT"]
    os.makedirs(out, exist_ok=True)
    image, pushed = resolve(env["IMAGE"], env["PLATFORM"], token)
    sbom_name, _ = names(image.rpartition("@")[2])
    if object_exists(sbom_name, token):
        state = "already stored (generated by an earlier run)"
    else:
        state = store_sbom(env, image, pushed, sbom_name, os.path.join(out, "sbom.cdx.json"), token)
    summary = f"SBOM {state} as gs://{BUCKET}/{sbom_name}; the deploy is recorded by a later job"
    with open(env["GITHUB_STEP_SUMMARY"], "a") as f:
        f.write(f"`{image}`: {summary}\n\n")
    print(f"{image}: {summary}")


def mark() -> None:
    env = os.environ
    _, loaded_name = names(env["DIGEST"])
    body = json.dumps({"loaded_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                       "run_id": env["GITHUB_RUN_ID"], "repository": env["GITHUB_REPOSITORY"]}).encode()
    if not create_object(loaded_name, body, env["TOKEN"]):
        print(f"gs://{BUCKET}/{loaded_name} already written by a concurrent deploy")


if __name__ == "__main__":
    {"sbom": sbom, "prepare": prepare, "mark": mark}[sys.argv[1]]()
