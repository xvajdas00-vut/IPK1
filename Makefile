CC      = gcc
CFLAGS  = -std=c17 -Wall -Wextra -pedantic
LIBS	= -lpcap
TARGET  = ipk-L4-scan

SRCS    = main.c args.c ports.c resolver.c scanner.c
OBJS    = $(SRCS:.c=.o)

TEST_BIN = tests_bin

.PHONY: all clean test NixDevShellName

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LIBS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

test: $(TEST_BIN)
	chmod +x ./$(TEST_BIN)
	./$(TEST_BIN)

$(TEST_BIN): tests.c ports.c resolver.c
	$(CC) $(CFLAGS) -o $(TEST_BIN) tests.c ports.c resolver.c

NixDevShellName:
	@echo c

clean:
	rm -f $(OBJS) $(TARGET) $(TEST_BIN)