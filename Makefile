# ══════════════════════════════════════════════════════════════════
#  Tomato VPN — Makefile
#  Supports: Linux, macOS
# ══════════════════════════════════════════════════════════════════

CC      = gcc
TARGET  = tomato
SRC     = src/main.c src/tun.c src/crypto.c src/packet.c \
          src/server.c src/client.c src/util.c

# ── Detect OS ──────────────────────────────────────────────────────
UNAME := $(shell uname -s)

ifeq ($(UNAME), Linux)
  # ── Linux ────────────────────────────────────────────────────────
  # Try pkg-config first; fall back to manual paths used in CI
  OPENSSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null || echo "-I/usr/include/node")
  OPENSSL_LIBS   := $(shell pkg-config --libs   openssl 2>/dev/null || echo "-L/usr/local/lib -lssl -lcrypto")

  CFLAGS  = -Wall -Wextra -O2 -Iinclude $(OPENSSL_CFLAGS) -pthread
  LDFLAGS = $(OPENSSL_LIBS) -lpthread

else ifeq ($(UNAME), Darwin)
  # ── macOS (Homebrew OpenSSL) ─────────────────────────────────────
  BREW_PREFIX := $(shell brew --prefix openssl 2>/dev/null || echo "/opt/homebrew/opt/openssl")

  CFLAGS  = -Wall -Wextra -O2 -Iinclude \
            -I$(BREW_PREFIX)/include \
            -pthread
  LDFLAGS = -L$(BREW_PREFIX)/lib -lssl -lcrypto -lpthread

else
  $(error Unsupported OS: $(UNAME). On Windows, open tomato.sln or see docs/windows.md)
endif

# ── Targets ────────────────────────────────────────────────────────
.PHONY: all clean install uninstall

all: $(TARGET)
	@echo ""
	@echo "  Build successful → ./$(TARGET)"
	@echo "  Run with: sudo ./$(TARGET) -h"
	@echo ""

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

clean:
	rm -f $(TARGET)

install: $(TARGET)
	install -m 755 $(TARGET) /usr/local/bin/$(TARGET)
	@echo "Installed → /usr/local/bin/$(TARGET)"

uninstall:
	rm -f /usr/local/bin/$(TARGET)
	@echo "Uninstalled"
