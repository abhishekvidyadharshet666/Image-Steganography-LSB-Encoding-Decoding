CC = gcc
CFLAGS = -std=c11 -Wall -Wextra -Wpedantic -O2
TARGET = stego

all: $(TARGET)

$(TARGET): stego.c
	$(CC) $(CFLAGS) stego.c -o $(TARGET)

clean:
	rm -f $(TARGET) stego.bmp decoded.txt recovered.txt

.PHONY: all clean
