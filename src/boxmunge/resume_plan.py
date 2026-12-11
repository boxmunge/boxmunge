# SPDX-License-Identifier: Apache-2.0
"""The exact registry digests and local image IDs a normal resume starts."""
from boxmunge import docker_containers
from boxmunge.deployed_inventory import load_deployed_inventory, startup_image_ref


def images(project, paths):
    from boxmunge.commands.resume_cmd import _compose_files, _services_to_pull
    registry, unidentified = _services_to_pull(project, paths)
    if unidentified:
        raise ValueError("Resume cannot pin unidentified registry services: " + ", ".join(unidentified) + ". Deploy and review their images over SSH first.")
    inventory = load_deployed_inventory(paths.project_dir(project), _compose_files(project, paths), project)
    local = {}
    for name, service in sorted(inventory.services.items()):
        if not service.expected or name in registry:
            continue
        ref = startup_image_ref(project, service)
        image = docker_containers.local_image(ref)
        if image is None:
            raise ValueError(f"Resume image for {name} is absent. Deploy this project over SSH before resuming it from a plugin.")
        local[name] = {"ref": ref, "image_id": image.image_id}
    return {"registry": registry, "local": local}
