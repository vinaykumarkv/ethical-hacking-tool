"""CLI entry point for ethical-hacking-tool."""

import sys
from ethical_hacking_tool.core import Config, EthicalScanner


def main():
    config = Config(
        AUTHORIZED_TARGETS=[
            # "192.168.1.0/24",
            # "pentest-client.com",
        ],
        ENGAGEMENT_ID="PT-2026-001",
        RATE_LIMIT_DELAY=0.5,
        OUTPUT_DIR="./reports",
    )

    scanner = EthicalScanner(config)

    print("[INFO] Ethical Scanner initialized.")
    print("[WARNING] Only scan systems you have explicit written authorization to test.")
    print("[INFO] Edit __main__.py to uncomment and configure your scan targets.")
    print("[INFO] Or launch the web UI with: uv run streamlit run src/ethical_hacking_tool/ui.py")

    # Uncomment and configure for your engagement:
    # scanner.run_network_scan("192.168.1.10", ports="22,80,443,8080")
    # scanner.run_web_scan("https://pentest-client.com")
    # scanner.run_subdomain_enum("pentest-client.com")
    # scanner.run_api_fuzz("https://pentest-client.com")


if __name__ == "__main__":
    main()
