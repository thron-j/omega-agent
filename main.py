#!/usr/bin/env python3
# main.py - Main entry point for Omega Agent

import os
import sys
import argparse
import logging
import signal
import time
import subprocess
from omega_agent import OmegaAgent
from constants import DEFAULT_CONFIG_PATH

def launch_model_updater():
    updater_path = os.path.join(os.path.dirname(__file__), "model_update_loop.py")
    if os.path.exists(updater_path):
        try:
            subprocess.Popen(
                ["python3", updater_path],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            logger.info("Model updater loop launched successfully.")
        except Exception as e:
            logger.error(f"Failed to launch model updater: {e}")
    else:
        logger.warning("Model updater script not found.")

def launch_haven_autolearn():
    script_path = os.path.join(os.path.dirname(__file__), "haven_autolearn.py")
    if os.path.exists(script_path):
        try:
            subprocess.Popen(
                ["python3", script_path],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            print("[Haven] AutoLearn launched successfully.")
        except Exception as e:
            print(f"[Haven] Failed to launch AutoLearn: {e}")
    else:
        print("[Haven] haven_autolearn.py not found.")

def parse_arguments():
    parser = argparse.ArgumentParser(description="Omega Agent - Haven+Omega Cybersecurity Platform")
    parser.add_argument("--config", help="Path to configuration file", default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--debug", help="Enable debug logging", action="store_true")
    parser.add_argument("--web", help="Enable web interface", action="store_true")
    parser.add_argument("--restart", help="Restart if already running", action="store_true")
    return parser.parse_args()

def setup_logging(debug=False):
    log_level = logging.DEBUG if debug else logging.INFO
    logging.basicConfig(
        level=log_level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler("omega_agent.log")
        ]
    )
    return logging.getLogger("OmegaMain")

def check_already_running():
    try:
        import psutil
        current_pid = os.getpid()
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            if proc.info['pid'] != current_pid and proc.info['name'] == 'python':
                cmdline = ' '.join(proc.info['cmdline'])
                if 'main.py' in cmdline and 'omega_agent.py' in cmdline:
                    return proc.info['pid']
        return None
    except ImportError:
        return None

def main():
    args = parse_arguments()
    global logger
    logger = setup_logging(args.debug)

    existing_pid = check_already_running()
    if existing_pid:
        if args.restart:
            logger.info(f"Killing existing Omega Agent process (PID: {existing_pid})")
            try:
                import psutil
                p = psutil.Process(existing_pid)
                p.terminate()
                p.wait(10)
                if p.is_running():
                    p.kill()
            except Exception as e:
                logger.error(f"Failed to kill existing process: {e}")
        else:
            logger.error(f"Omega Agent is already running (PID: {existing_pid}). Use --restart to force restart.")
            sys.exit(1)

    logger.info("Starting Omega Agent...")

    try:
        agent = OmegaAgent(config_path=args.config)

        if args.debug:
            agent.config["log_level"] = "DEBUG"
            agent.logger.setLevel(logging.DEBUG)

        if args.web:
            agent.config["web_interface"] = {"enabled": True, "host": "127.0.0.1", "port": 8080}
            agent._initialize_web_interface()

        agent.start()

        # ✅ Launch sub-services
        launch_model_updater()
        launch_haven_autolearn()

        def signal_handler(sig, frame):
            logger.info(f"Received signal {sig}, shutting down...")
            agent.stop()
            sys.exit(0)

        signal.signal(signal.SIGINT, signal_handler)
        signal.signal(signal.SIGTERM, signal_handler)

        while True:
            time.sleep(1)

    except Exception as e:
        logger.critical(f"Fatal error: {e}", exc_info=True)
        sys.exit(1)

if __name__ == "__main__":
    main()
