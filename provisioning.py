# $language = "Python3"
# $interface = "1.0"

"""
Cisco Provisioning Script

This is a script to provision, make standard changes and reporting on Cisco devices at Kungsbacka kommun.
It provides integration with several tools and systems used by the network team.

Version:    2027.1.1
Author:     Fredrik Karlsson (fredrik.karlsson@kungsbacka.se)
Maintainer: Fredrik Karlsson (fredrik.karlsson@kungsbacka.se)
Legal:      For Kungsbacka kommun internal use only!
License:    This script and its components are subject to confidentiality and may not be distributed to anyone other than authorized personnel for its express purpose
"""

# Architectural considerations
#
# This script is intentionally maintained as a single file due to limitations encountered when sharing SecureCRT
# runtime objects across separate Python modules.
#
# Imports are placed within functions to reduce startup time, defer dependency loading and allow individual
# functions to be reused independently.
#
# SecureCRT terminal communication requires careful handling of output buffers and command timing.
#
# Combinations of Send(), WaitForString(), ReadString() and Sleep() are intentional and have been refined
# through practical testing over several years.
#
# Do not remove or reorder these calls without verifying the behavior on supported devices and connection types.

###
# start script
###

# create menu header and title
menu_headtext = (
  f" Version {__doc__.split('Version:')[1].split(chr(10))[0].strip()}\n"
  f" By {__doc__.split('Author:')[1].split(chr(10))[0].strip()}\n"
  f" {__doc__.split('Legal:')[1].split(chr(10))[0].strip()}"
)
menu_title = __doc__.splitlines()[1]

# handle if script is executed outside of securecrt
try:
  # SecureCRT injects the crt object into the Python runtime. Assign it to an explicit variable for static code analysis.
  crt_object = crt # type: ignore[name-defined]
except NameError:
  # name crt is not defined thus run from command line
  menu_headdel = "=" * round(len(max(menu_headtext.split(chr(10)), key = len)) + 1) # create delimiter dynamically after header length
  print(f'{menu_headdel}\n {menu_title}\n{menu_headtext}\n{menu_headdel}\nScript not run from SecureCRT, Exiting!')
else:
  session: dict = {} # contains active session information shared with functions
  secret: dict = {} # usernames, passwords and keys shared with functions
  checks = pre_checks() # contains all global values and settings
  while checks["status"] == "success":
    # run mainmenu
    mainmenu(menu_headtext, menu_title)
    break
  else:
    # prestart checks failed
    crt_box_message(checks["reason"], "Error", "Stop")

###
# end script
###
