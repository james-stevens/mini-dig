#
# (c) Copyright 2020-2025 JRCS Ltd - All Right Reserved
#
CC=gcc
ALL_FLAGS=-Wall -Wextra -Wshadow -pedantic -Wno-variadic-macros -Wnull-dereference -Wformat=2 -Wno-format-y2k
CFLAGS=-O2 $(ALL_FLAGS)
# CFLAGS=-ggdb $(ALL_FLAGS)
LDFLAGS=
#
OBJS=dig.o dns.o edns.o liball.o log_message.o mush.o socket.o udp_sock.o base64.o
TARGET=dig

ALL: depends depends.include $(TARGET)

install:
	strip -p dig
	cp -au dig ../bin

all:
	sh -c "make ALL"

depends:
	./make_depends

depends.include:
	./make_depends

-include depends
-include depends.include

strip:
	strip -p $(TARGET)

test: $(TARGET)
	sh tests/run_tests.sh

clean:
	rm -f $(OBJS) $(TARGET) depends depends.include .depends.*

$(TARGET): $(OBJS)
