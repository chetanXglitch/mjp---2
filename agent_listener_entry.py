
# Entry point for the agent listener executable
import sys
import os

# Add the current directory to the path so we can import the proto module
current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)

# Import and run the agent listener
from proto.agent.agent_listener import start_server
from proto.agent.http_handler import start_http_server
import threading

if __name__ == "__main__":
    # Start the socket server in a separate thread
    socket_thread = threading.Thread(target=start_server)
    socket_thread.daemon = True
    socket_thread.start()
    
    # Start the HTTP server in the main thread
    start_http_server()
