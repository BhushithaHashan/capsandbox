CC = gcc
CFLAGS = -Wall -Wextra -Werror -O2
LDLIBS = -lcap

TARGET = capsandbox

all: $(TARGET)

$(TARGET): src/main.c
	$(CC) $(CFLAGS) $< -o $@ $(LDLIBS)

clean:
	rm -f $(TARGET)

.PHONY: all clean
