# SPDX-License-Identifier: Apache-2.0
"""The health wait after a container-update recreate (container_recreate)."""
from __future__ import annotations

from tests.container_update_fakes import image_id


class TestWaitHealthy:
    def test_unhealthy_wait_reads_containers_by_label(self, fake_containers):
        from boxmunge.container_recreate import wait_healthy
        fake_containers.run("caddy", "caddy", image_id(1), name="boxmunge-caddy",
                            running=False)
        assert wait_healthy("caddy", ["caddy"]) == (False, ["caddy"])

    def test_one_shot_that_finished_again_is_healthy(self, fake_containers):
        from boxmunge.container_recreate import wait_healthy
        fake_containers.run("caddy", "caddy", image_id(1), health="healthy")
        fake_containers.run("caddy", "migrate", image_id(1), running=False, exit_code=0,
                            restart_policy="no")
        assert wait_healthy("caddy", ["caddy", "migrate"],
                             frozenset({"migrate"})) == (True, [])

    def test_one_shot_that_failed_is_unhealthy(self, fake_containers):
        from boxmunge.container_recreate import wait_healthy
        fake_containers.run("caddy", "caddy", image_id(1), health="healthy")
        fake_containers.run("caddy", "migrate", image_id(1), running=False, exit_code=3,
                            restart_policy="no")
        assert wait_healthy("caddy", ["caddy", "migrate"],
                             frozenset({"migrate"})) == (False, ["migrate"])

    def test_long_running_service_that_now_exits_zero_is_unhealthy(self, fake_containers):
        from boxmunge.container_recreate import wait_healthy
        fake_containers.run("caddy", "caddy", image_id(2), running=False, exit_code=0,
                            restart_policy="no")
        assert wait_healthy("caddy", ["caddy"]) == (False, ["caddy"])

    def test_one_shots_are_judged_on_the_pre_update_containers(self, fake_containers):
        from boxmunge.container_update import one_shot_services
        from boxmunge.deployed_inventory import DeployedService
        done = fake_containers.run("p", "migrate", image_id(1), running=False, exit_code=0,
                                   restart_policy="no")
        up = fake_containers.run("p", "web", image_id(1))
        services = {
            "migrate": DeployedService("migrate", "m:1", False, True, (done,)),
            "web": DeployedService("web", "w:1", False, True, (up,)),
        }
        assert one_shot_services(services) == {"migrate"}
