CC      = gcc
CFLAGS  = -std=c17 -Wall -Wextra -pedantic
TARGET  = ipk-L4-scan
 
.PHONY: all clean test NixDevShellName
 
all: $(TARGET)
 
$(TARGET): main.c
	$(CC) $(CFLAGS) -o $(TARGET) main.c
 
NixDevShellName:
	@echo c
 
clean:
	rm -f $(TARGET)
 
test:
	@echo "No tests yet."