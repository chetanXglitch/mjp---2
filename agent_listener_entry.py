# Entry point for the agent listener executable
import os
import sys
import threading

# Add the current directory to the path so we can import the proto module
current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)

from proto.agent.agent_listener import start_server
from proto.agent.http_handler import start_http_server
from proto.pro.protocol import DEFAULT_AGENT_HTTP_PORT, DEFAULT_AGENT_PORT

if __name__ == "__main__":
    # Start the TCP agent server on port 23033 (configurable via ZAMBOT_AGENT_PORT)
    socket_thread = threading.Thread(target=start_server, kwargs={"port": DEFAULT_AGENT_PORT}, daemon=True)
    socket_thread.start()

    # Start the HTTP server on a separate port (default 23034) to avoid colliding with TCP 23033
    start_http_server(port=DEFAULT_AGENT_HTTP_PORT)
