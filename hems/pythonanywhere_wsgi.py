# PythonAnywhere WSGI configuration for the HAMCO HEMS Flask app.
#
# On PythonAnywhere, the real WSGI file lives at:
#     /var/www/hamco_pythonanywhere_com_wsgi.py
# Open that file in the "Web" tab (or the Files tab), DELETE everything in it,
# and paste the contents of THIS file in its place. Then click the green
# "Reload" button on the Web tab.
#
# The only line you may need to change is PROJECT_DIR below: it must point at
# the folder that contains app.py / seed.py on your PythonAnywhere account.

import sys

# --- Path to the "hems" folder on PythonAnywhere -----------------------------
# If you cloned this git repo into your home directory, the app lives at:
#     /home/hamco/eventmanagementsysytem/hems
# If you instead uploaded/unzipped just the hems folder to your home directory,
# it would be:
#     /home/hamco/hems
PROJECT_DIR = "/home/hamco/eventmanagementsysytem/hems"

if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

# PythonAnywhere looks for a WSGI callable named "application".
from app import app as application
