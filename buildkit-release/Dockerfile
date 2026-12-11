# The standard (not rootless) BuildKit image that release.yml's
# docker-container builder runs to build and push the dashboard starter.
# Nothing builds this file: it is where Dependabot sees the pin and proposes
# bumps. It stays at the same version as the build worker's rootless image
# (buildkit/Dockerfile), and tests/test_release_pinning.py keeps the
# workflow, this file and that version in step.
FROM moby/buildkit:v0.35.1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c
