"""
setup.py

One-command setup for the AI & Machine Learning module.
Creates an isolated virtual environment, installs all dependencies into
it (avoiding version conflicts with anything else on your system), and
checks for Ollama.

Usage:
    python setup.py

Then activate the environment it creates:
    Windows:      venv\\Scripts\\activate
    Mac/Linux:    source venv/bin/activate

Why a venv instead of installing globally:
    Keeps this project's exact dependency versions isolated from any
    other Python project on your machine, so nothing conflicts and
    nothing needs --break-system-packages.
"""

import subprocess
import sys
import os
import shutil
import platform

VENV_DIR = "venv"
REQUIREMENTS_FILE = "requirements.txt"
MIN_PYTHON = (3, 9)


def step(msg):
    print(f"\n=== {msg} ===")


def check_python_version():
    step("Checking Python version")
    if sys.version_info < MIN_PYTHON:
        sys.exit(
            f"ERROR: Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]}+ is required. "
            f"You have {sys.version_info.major}.{sys.version_info.minor}. "
            f"Please install a newer Python version."
        )
    print(f"OK — Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")


def create_venv():
    step("Creating virtual environment")
    if os.path.isdir(VENV_DIR):
        print(f"'{VENV_DIR}' already exists — skipping creation.")
        return
    result = subprocess.run([sys.executable, "-m", "venv", VENV_DIR])
    if result.returncode != 0:
        sys.exit("ERROR: Failed to create virtual environment.")
    print(f"Created '{VENV_DIR}'.")


def venv_python():
    """Path to the python executable inside the venv, cross-platform."""
    if platform.system() == "Windows":
        return os.path.join(VENV_DIR, "Scripts", "python.exe")
    return os.path.join(VENV_DIR, "bin", "python")


def install_requirements():
    step("Installing dependencies (this can take a few minutes — torch/transformers are large)")
    if not os.path.isfile(REQUIREMENTS_FILE):
        sys.exit(f"ERROR: '{REQUIREMENTS_FILE}' not found in this folder.")

    py = venv_python()
    # Upgrade pip first — avoids a surprising number of install failures
    subprocess.run([py, "-m", "pip", "install", "--upgrade", "pip"], check=True)

    result = subprocess.run([py, "-m", "pip", "install", "-r", REQUIREMENTS_FILE])
    if result.returncode != 0:
        sys.exit(
            "ERROR: Dependency installation failed. Common fixes:\n"
            "  - Check your internet connection\n"
            "  - Make sure you have enough disk space (torch is ~2-3GB)\n"
            "  - Try running this script again (sometimes it's a transient network issue)"
        )
    print("All dependencies installed successfully.")


def check_ollama():
    step("Checking for Ollama (needed for report_summarizer.py)")
    if shutil.which("ollama") is None:
        print(
            "Ollama not found on your PATH.\n"
            "Install it from https://ollama.com, then run:\n"
            "  ollama pull qwen2.5:3b\n"
            "(report_summarizer.py and generate_case_reports.py need this — "
            "the phishing detector and threat predictor don't.)"
        )
    else:
        print("Ollama found. Make sure the model is pulled:  ollama pull qwen2.5:3b")


def check_env_file():
    step("Checking for .env file")
    if os.path.isfile(".env"):
        print(".env already exists — leaving it as is.")
    elif os.path.isfile(".env.example"):
        shutil.copy(".env.example", ".env")
        print("Created .env from .env.example — open it and fill in your real DB_PASSWORD.")
    else:
        print("No .env.example found — skipping. You'll need to create .env manually (see README.md).")


def print_next_steps():
    activate_cmd = (
        r"venv\Scripts\activate" if platform.system() == "Windows" else "source venv/bin/activate"
    )
    step("Setup complete")
    print(f"""Next steps:
  1. Activate the environment:
       {activate_cmd}
  2. Edit .env and fill in your real DB_PASSWORD
  3. (Optional, for summarization) Install Ollama and run:
       ollama pull qwen2.5:3b
  4. Run any script, e.g.:
       python threat_predictor.py
""")


def main():
    check_python_version()
    create_venv()
    install_requirements()
    check_env_file()
    check_ollama()
    print_next_steps()


if __name__ == "__main__":
    main()
