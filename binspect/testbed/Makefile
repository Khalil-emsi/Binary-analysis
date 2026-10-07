# Testbed samples for binspect.
#
# -O0   keep the disassembly close to the source, so following jumps makes sense
# -g0   no debug info; symbols still present via .symtab
# -no-pie fixed load addresses, so addresses in binspect match objdump output
CC      ?= gcc
CFLAGS  ?= -O0 -g0 -no-pie -Wall -Wextra

SAMPLES := dropper beacon control
BINS    := $(addprefix bin/,$(SAMPLES))

all: $(BINS)

bin/%: src/%.c | bin
	$(CC) $(CFLAGS) -o $@ $<

bin:
	mkdir -p bin

# Stripped copies, to compare against the originals in the Symbols panel.
# strip works in a scratch directory and only the finished file is copied
# back, because strip renames a temp file into place and some mounted
# filesystems refuse the unlink, leaving debris behind.
stripped: $(BINS)
	@for s in $(SAMPLES); do \
		cp bin/$$s /tmp/$$s.strip && strip /tmp/$$s.strip && \
		cp /tmp/$$s.strip bin/$$s.stripped && rm -f /tmp/$$s.strip; \
	done
	@echo "stripped copies written to bin/"

clean:
	rm -f bin/*

.PHONY: all stripped clean
