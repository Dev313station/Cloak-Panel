# cloak-panel firejail profile for Firefox
# Required by the panel check: quiet, private-tmp, seccomp.
quiet
private-tmp
seccomp
nonewprivs
caps.drop all
protocol unix,inet,inet6
