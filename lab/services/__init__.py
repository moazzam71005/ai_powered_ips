"""The servers that run on the lab's server machine and get attacked.

Each module has start(host, port) -> Service, and runs on its own with
python3 -m lab.services.<name> (lab/lab.sh does that inside the server's namespace).
"""
import signal
import threading


class Service:
    """A running server: .port is where it listens, .stop() shuts it down."""

    def __init__(self, port, stop):
        self.port = port
        self._stop = stop

    def stop(self):
        self._stop()


def run_until_terminated(service, name):
    """For the command-line entry points: serve until SIGTERM or Ctrl-C."""
    done = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: done.set())
    print(f"{name} listening on port {service.port}", flush=True)
    try:
        done.wait()
    except KeyboardInterrupt:
        pass
    finally:
        service.stop()
