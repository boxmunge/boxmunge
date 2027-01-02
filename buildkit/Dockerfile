# The rootless BuildKit image every project's build worker runs
# (src/boxmunge/project_builder.py, BUILDKIT_IMAGE). Nothing builds this file:
# it is where Dependabot sees the pin and proposes bumps, which then need a
# Trivy scan and the build-worker integration tests before they merge.
# tests/test_release_pinning.py keeps the two pins in step.
FROM moby/buildkit:v0.35.2-rootless@sha256:0d706fe3ed5604c894881c3c2b15a15f786f90520c3e40d3954b93c03db52585
