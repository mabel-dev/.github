"""Record a deployed image's SBOM and the deploy itself, as raw objects in GCS.

Run by action.yml. Standard library only. Environment: IMAGE, WORKLOAD, PLATFORM, TOKEN
(a Google access token), and the GITHUB_* variables Actions sets.

Writes, in gs://mabel_logs (raw objects; the lasting record is the opteryx.sbom dataset):

  sbom/images/sha256-<hex>.cdx.json
      Syft's CycloneDX SBOM of the image, written once per digest. If it already exists
      Syft does not run (no duplicate generation for the same digest).

  sbom/deploys/<YYYY-MM-DD>/<time>-<hex12>-<run id>-<attempt>.json
      One per deploy, always: workload, image digest, repository, commit, run. These give
      workload_runs_image and the digest -> repo + commit provenance.
"""

import datetime
import json
import os
import subprocess
import tempfile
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


def resolve(image: str, platform: str, token: str) -> str:
    """The `platform` image's digest, the one Cloud Run records: an index is opened."""
    repository, reference = split_reference(image)
    host, _, path = repository.partition("/")
    request = urllib.request.Request(
        f"https://{host}/v2/{path}/manifests/{reference}",
        headers={"Authorization": f"Bearer {token}", "Accept": ACCEPT},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        body = json.loads(response.read())
        content_type = response.headers.get("Content-Type", "").split(";")[0]
        header_digest = response.headers.get("Docker-Content-Digest")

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
        return f"{repository}@{matches[0]}"

    if not header_digest:
        raise ValueError(f"{image}: registry returned no Docker-Content-Digest")
    return f"{repository}@{header_digest}"


def object_exists(name: str, token: str) -> bool:
    url = f"https://storage.googleapis.com/storage/v1/b/{BUCKET}/o/{urllib.parse.quote(name, safe='')}"
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(request, timeout=30):
            return True
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return False
        raise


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


def generate_sbom(image: str, token: str) -> bytes:
    repository, _ = split_reference(image)
    env = dict(
        os.environ,
        SYFT_REGISTRY_AUTH_AUTHORITY=repository.partition("/")[0],
        SYFT_REGISTRY_AUTH_USERNAME="oauth2accesstoken",
        SYFT_REGISTRY_AUTH_PASSWORD=token,
    )
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "sbom.cdx.json")
        subprocess.run(["syft", "scan", f"registry:{image}", "-o", f"cyclonedx-json={path}"], env=env, check=True)
        with open(path, "rb") as f:
            body = f.read()
    sbom = json.loads(body)
    if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("components"):
        raise ValueError(f"{image}: Syft produced no CycloneDX components")
    return body


def main() -> None:
    env = os.environ
    token = env["TOKEN"]
    workload = env["WORKLOAD"]
    if not workload.startswith("//"):
        raise ValueError(f"WORKLOAD must be a Cloud Asset name (//<service>/...), got {workload!r}")

    image = resolve(env["IMAGE"], env["PLATFORM"], token)
    digest = image.rpartition("@")[2]
    hex_digest = digest.removeprefix("sha256:")
    sbom_name = f"{PREFIX}/images/sha256-{hex_digest}.cdx.json"

    if object_exists(sbom_name, token):
        sbom_state = "already recorded"
    else:
        written = create_object(sbom_name, generate_sbom(image, token), token)
        sbom_state = "generated" if written else "written concurrently by another deploy"

    now = datetime.datetime.now(datetime.timezone.utc)
    record = {
        "workload_id": workload,
        "image": image,
        "digest": digest,
        "platform": env["PLATFORM"],
        "repository": env["GITHUB_REPOSITORY"],
        "commit_sha": env["GITHUB_SHA"],
        "run_url": f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}/actions/runs/{env['GITHUB_RUN_ID']}",
        "deployed_at": now.isoformat(),
        "sbom_object": f"gs://{BUCKET}/{sbom_name}",
    }
    deploy_name = (
        f"{PREFIX}/deploys/{now:%Y-%m-%d}/{now:%H%M%S}-{hex_digest[:12]}"
        f"-{env['GITHUB_RUN_ID']}-{env['GITHUB_RUN_ATTEMPT']}.json"
    )
    if not create_object(deploy_name, json.dumps(record).encode(), token):
        raise RuntimeError(f"gs://{BUCKET}/{deploy_name} already exists: deploy records must be unique")

    with open(env["GITHUB_STEP_SUMMARY"], "a") as f:
        f.write(f"SBOM for `{image}`: {sbom_state} (`gs://{BUCKET}/{sbom_name}`)\n\n")
        f.write(f"deploy recorded: `gs://{BUCKET}/{deploy_name}`\n")
    print(f"sbom {sbom_state}: gs://{BUCKET}/{sbom_name}")
    print(f"deploy recorded: gs://{BUCKET}/{deploy_name}")


if __name__ == "__main__":
    main()
