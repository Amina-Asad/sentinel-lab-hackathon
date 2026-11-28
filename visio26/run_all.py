import argparse
import threading
from werkzeug.serving import make_server

from apps.vulnerable.app import create_app as create_vulnerable_app
from apps.fixed.app import create_app as create_fixed_app
from apps.dashboard.app import create_app as create_dashboard_app


def serve(app, host, port):
    server = make_server(host, port, app, threaded=True)
    server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()

    apps = [
        ("vulnerable", create_vulnerable_app(), 5000),
        ("fixed", create_fixed_app(), 5002),
        ("dashboard", create_dashboard_app(), 5001),
    ]
    threads = []
    for name, app, port in apps:
        thread = threading.Thread(target=serve, args=(app, args.host, port), daemon=True)
        thread.start()
        threads.append(thread)
        print(f"{name.title()}: http://{args.host}:{port}")

    try:
        while True:
            threading.Event().wait(1)
    except KeyboardInterrupt:
        pass
