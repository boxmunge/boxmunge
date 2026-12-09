# The rootless BuildKit image every project's build worker runs
# (src/boxmunge/project_builder.py, BUILDKIT_IMAGE). Nothing builds this file:
# it is where Dependabot sees the pin and proposes bumps, which then need a
# Trivy scan and the build-worker integration tests before they merge.
# tests/test_release_pinning.py keeps the two pins in step.
FROM moby/buildkit:v0.35.1-rootless@sha256:7d02292556e66feea6d2d89b7ec143503b57e4f59a4efc6b7ece8547e4d3e5be
