CC ?= gcc
CFLAGS ?= -Os -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wno-unused-parameter -ffunction-sections -fdata-sections
LDFLAGS ?= -Wl,--gc-sections
MONO := third_party/monocypher
BIN := kilo-panel

HEADERS := $(MONO)/monocypher.h
SOURCES := src/kilo_panel.c $(MONO)/monocypher.c

all: $(BIN)

$(BIN): $(SOURCES) $(HEADERS)
	$(CC) $(CFLAGS) -I$(MONO) $(SOURCES) -o $(BIN) $(LDFLAGS)
	@size $(BIN) | tail -1

selftest: $(BIN)
	./$(BIN) --selftest ../../vectors/interop.flat

clean:
	rm -f $(BIN)

.PHONY: all selftest clean
