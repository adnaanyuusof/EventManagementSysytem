#!/usr/bin/env bash
# One-shot setup for the HEMS Flask app on PythonAnywhere.
#
# HOW TO USE:
#   1. On PythonAnywhere, open the "Consoles" tab and start a "Bash" console.
#   2. Paste this whole block and press Enter:
#
#        curl -sSL https://raw.githubusercontent.com/adnaanyuusof/eventmanagementsysytem/claude/pythonanywhere-deployment-5ofcgf/hems/setup_on_pythonanywhere.sh | bash
#
#   3. When it finishes, follow the printed "NEXT STEPS" to create the web app
#      in the "Web" tab (that part needs a few clicks in the UI).
#
# Re-running this script later just updates the code and dependencies.

set -e

REPO_URL="https://github.com/adnaanyuusof/eventmanagementsysytem.git"
BRANCH="claude/pythonanywhere-deployment-5ofcgf"
CLONE_DIR="$HOME/eventmanagementsysytem"
PROJECT_DIR="$CLONE_DIR/hems"
VENV_NAME="hamco-venv"

echo "==> Getting the code..."
if [ -d "$CLONE_DIR/.git" ]; then
    git -C "$CLONE_DIR" fetch origin "$BRANCH"
    git -C "$CLONE_DIR" checkout "$BRANCH"
    git -C "$CLONE_DIR" pull origin "$BRANCH"
else
    git clone -b "$BRANCH" "$REPO_URL" "$CLONE_DIR"
fi

echo "==> Creating/using virtualenv '$VENV_NAME' (Python 3.11)..."
# mkvirtualenv is provided by virtualenvwrapper, preloaded in PythonAnywhere consoles.
source "$(command -v virtualenvwrapper.sh)" 2>/dev/null || true
if [ ! -d "$WORKON_HOME/$VENV_NAME" ]; then
    mkvirtualenv --python=/usr/bin/python3.11 "$VENV_NAME"
fi
workon "$VENV_NAME"

echo "==> Installing dependencies..."
pip install -r "$PROJECT_DIR/requirements.txt"

cat <<EOF

============================================================
 CODE IS READY at: $PROJECT_DIR
 Virtualenv:       $VENV_NAME
============================================================

 NEXT STEPS (in the PythonAnywhere "Web" tab):

 1. Add a new web app  ->  Manual configuration  ->  Python 3.11
 2. Set these fields:
      Source code:        $PROJECT_DIR
      Working directory:  $PROJECT_DIR
      Virtualenv:         $VENV_NAME
 3. Click the "WSGI configuration file" link, delete everything in it,
    and paste the contents of:
      $PROJECT_DIR/pythonanywhere_wsgi.py
 4. (Optional) Under "Static files" add:
      URL: /static/   Directory: $PROJECT_DIR/static
 5. Click the green "Reload" button.

 Then open:  https://hamco.pythonanywhere.com/
 First login: admin@hamco.local / ChangeMe123!  (change it immediately)
============================================================
EOF
