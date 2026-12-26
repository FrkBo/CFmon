CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra
PREFIX  ?= /usr
BINDIR  := $(PREFIX)/bin
INITDIR := /etc/init.d
SYSCONFDIR := /etc/systemd/system

all: cfmon

cfmon: cfmon.c
	$(CC) $(CFLAGS) -o $@ $<

install: cfmon
	install -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(INITDIR)
	install -m 755 cfmon $(DESTDIR)$(BINDIR)/cfmon
	install -m 755 cfmon.init $(DESTDIR)$(INITDIR)/cfmon
	install -Dm 644 cfmon.service $(DESTDIR)$(SYSCONFDIR)/cfmon.service

clean:
	rm -f cfmon
