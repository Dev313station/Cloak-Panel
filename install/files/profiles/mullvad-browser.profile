# cloak-panel firejail profile for Mullvad Browser
# Required by the panel check: quiet, private-tmp, seccomp.
quiet
private-tmp
seccomp
nonewprivs
caps.drop all
protocol unix,inet,inet6
