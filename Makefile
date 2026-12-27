CC       ?= cc
CFLAGS   ?= -O2 -Wall -Wextra
PREFIX   ?= /usr
BINDIR   := $(PREFIX)/bin
INITDIR  := /etc/init.d
CONFDIR  := /etc/config

all: cfmon

cfmon: cfmon.c
	$(CC) $(CFLAGS) -o $@ $<

install: cfmon
	install -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(INITDIR) $(DESTDIR)$(CONFDIR)
	install -m 755 cfmon $(DESTDIR)$(BINDIR)/cfmon
	install -m 755 etc/init.d/cfmon $(DESTDIR)$(INITDIR)/cfmon
	# only install the sample config if one is not already present,
	# so upgrades do not clobber the user's lists
	[ -f $(DESTDIR)$(CONFDIR)/cfmon ] || \
	    install -m 644 etc/config/cfmon $(DESTDIR)$(CONFDIR)/cfmon

clean:
	rm -f cfmon
