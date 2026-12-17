# Don't change the "export PJ_VERSION_xxx" style, they are parsed by setup.py
export PJ_VERSION_MAJOR  := 2
export PJ_VERSION_MINOR  := 18
export PJ_VERSION_REV    :=
export PJ_VERSION_SUFFIX :=

export PJ_VERSION := $(PJ_VERSION_MAJOR).$(PJ_VERSION_MINOR)

ifneq ($(PJ_VERSION_REV),)
export PJ_VERSION := $(PJ_VERSION).$(PJ_VERSION_REV)
endif

ifneq ($(PJ_VERSION_SUFFIX),)
export PJ_VERSION := $(PJ_VERSION)$(PJ_VERSION_SUFFIX)
endif

# SFL ABI 1 for 2.18; also read by CMakeLists.txt.
export PJ_SONAME_VERSION ?= 21801
