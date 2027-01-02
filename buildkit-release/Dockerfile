# The standard (not rootless) BuildKit image that release.yml's
# docker-container builder runs to build and push the dashboard starter.
# Nothing builds this file: it is where Dependabot sees the pin and proposes
# bumps. It stays at the same version as the build worker's rootless image
# (buildkit/Dockerfile), and tests/test_release_pinning.py keeps the
# workflow, this file and that version in step.
FROM moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c
