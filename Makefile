CC      = gcc
CFLAGS  = -std=c17 -Wall -Wextra -pedantic
TARGET  = ipk-L4-scan

SRCS    = main.c args.c ports.c resolver.c
OBJS    = $(SRCS:.c=.o)

.PHONY: all clean test NixDevShellName

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

NixDevShellName:
	@echo c

clean:
	rm -f $(OBJS) $(TARGET)

test:
	@echo "No tests yet."