#!/usr/bin/env python3
"""
carla_feeder.py -- runs on the notebook next to the CARLA server.

Spawns an ego vehicle on autopilot (plus optional background traffic) and streams its state at --hz
to the ECU Pis as UDP text "t,speed_kmh,throttle,brake,steer" on port 5005. The ECU apps use it for
event payloads (ECU B) and for their request rate (ECU A requests faster while braking).

The stream goes to the ECUs' Wi-Fi addresses (*.local names), so simulator traffic never crosses the
bench bridge br0 and never appears in SOMEGuard's capture.

Requirements: CARLA server running (e.g. ./CarlaUE4.sh -RenderOffScreen) and the matching Python
client:  pip install carla==<server version>   (x86-64 notebook; there are no wheels for the Pi).

Usage:
    python3 carla_feeder.py --targets ecu-a.local ecu-b.local --npc 30 --no-rendering
"""
import argparse
import math
import random
import socket
import time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="localhost")
    ap.add_argument("--port", type=int, default=2000)
    ap.add_argument("--tm-port", type=int, default=8000)
    ap.add_argument("--targets", nargs="+", default=["ecu-a.local", "ecu-b.local"])
    ap.add_argument("--target-port", type=int, default=5005)
    ap.add_argument("--hz", type=float, default=20.0)
    ap.add_argument("--npc", type=int, default=20, help="background vehicles")
    ap.add_argument("--map", default=None, help="e.g. Town03 (default: current map)")
    ap.add_argument("--no-rendering", action="store_true", help="no GPU rendering (state only)")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--follow", action="store_true",
                    help="move the simulator's camera behind the ego car (server started with a window)")
    a = ap.parse_args()
    if a.follow and a.no_rendering:
        ap.error("--follow needs rendering: drop --no-rendering")

    import carla   # imported here so --help works without CARLA installed

    random.seed(a.seed)
    client = carla.Client(a.host, a.port)
    client.set_timeout(60.0)   # loading a new map can take > 20 s
    world = client.load_world(a.map) if a.map else client.get_world()
    if a.no_rendering:
        s = world.get_settings()
        s.no_rendering_mode = True
        world.apply_settings(s)

    tm = client.get_trafficmanager(a.tm_port)
    tm.set_random_device_seed(a.seed)
    bp_lib = world.get_blueprint_library()
    spawns = world.get_map().get_spawn_points()
    random.shuffle(spawns)

    actors = []
    try:
        ego_bp = bp_lib.find("vehicle.tesla.model3")
        ego_bp.set_attribute("role_name", "hero")
        ego = None
        for sp in spawns:
            ego = world.try_spawn_actor(ego_bp, sp)
            if ego:
                break
        if ego is None:
            raise SystemExit("could not spawn the ego vehicle")
        actors.append(ego)
        ego.set_autopilot(True, a.tm_port)

        car_bps = [b for b in bp_lib.filter("vehicle.*") if int(b.get_attribute("number_of_wheels")) == 4]
        for sp in spawns[1:1 + a.npc]:
            v = world.try_spawn_actor(random.choice(car_bps), sp)
            if v:
                v.set_autopilot(True, a.tm_port)
                actors.append(v)
        print(f"ego id={ego.id}, {len(actors) - 1} background vehicles; streaming to {a.targets}:{a.target_port}")

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dests = [(socket.gethostbyname(h), a.target_port) for h in a.targets]
        period = 1.0 / a.hz
        n, t_next = 0, time.time()
        spectator = world.get_spectator()
        while True:
            if a.follow:   # chase camera: 8 m behind, 3 m above, looking slightly down
                tr = ego.get_transform()
                fwd = tr.get_forward_vector()
                spectator.set_transform(carla.Transform(
                    carla.Location(x=tr.location.x - 8 * fwd.x, y=tr.location.y - 8 * fwd.y, z=tr.location.z + 3),
                    carla.Rotation(pitch=-15, yaw=tr.rotation.yaw)))
            v = ego.get_velocity()
            c = ego.get_control()
            speed = 3.6 * math.sqrt(v.x ** 2 + v.y ** 2 + v.z ** 2)
            msg = f"{time.time():.3f},{speed:.2f},{c.throttle:.3f},{c.brake:.3f},{c.steer:.3f}".encode()
            for d in dests:
                sock.sendto(msg, d)
            n += 1
            if n % int(10 * a.hz) == 0:
                print(f"speed={speed:6.1f} km/h throttle={c.throttle:.2f} brake={c.brake:.2f} steer={c.steer:+.2f}")
            t_next += period
            time.sleep(max(0.0, t_next - time.time()))
    except KeyboardInterrupt:
        pass
    finally:
        print("cleaning up actors")
        client.apply_batch([carla.command.DestroyActor(x) for x in actors])
        if a.no_rendering:
            s = world.get_settings()
            s.no_rendering_mode = False
            world.apply_settings(s)


if __name__ == "__main__":
    main()
