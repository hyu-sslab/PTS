CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra

.PHONY: all rdpmc-test clean
all: rdpmc-test
rdpmc-test: amd_rdpmc_test

amd_rdpmc_test: amd_rdpmc_test.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

clean:
	$(RM) amd_rdpmc_test
