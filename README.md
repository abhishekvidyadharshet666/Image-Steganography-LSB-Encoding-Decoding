# LSB Image Steganography in C

A command-line C project based on the supplied skeleton and requirements. It hides a secret file inside an uncompressed 24-bit BMP image by replacing the least significant bit of successive bytes in the BMP pixel-data region.

## Features
- Encode a text or other small file into a BMP carrier image.
- Validate BMP format and available image capacity before encoding.
- Store a magic signature (`#*`), file extension, and original file size in the image.
- Decode and recover the hidden file.
- Preserve the original BMP header and total file length.
- Useful errors for invalid input, unsupported BMP formats, and insufficient capacity.

## Requirements
- GCC or another C11 compiler
- An uncompressed 24-bit BMP image

## Build
Linux / Ubuntu / WSL:
```sh
make
```
Or compile directly:
```sh
gcc -std=c11 -Wall -Wextra -Wpedantic -O2 stego.c -o stego
```

## Run
Encode `secret.txt` into `beautiful.bmp`:
```sh
./stego -e beautiful.bmp secret.txt stego.bmp
```
Decode the message:
```sh
./stego -d stego.bmp recovered.txt
```
Optional output filenames may be omitted:
```sh
./stego -e beautiful.bmp secret.txt
./stego -d stego.bmp
```

Compare the original and recovered secret:
```sh
cmp secret.txt recovered.txt
```
No output from `cmp` means the files are identical.

## How it works
Each payload byte is represented by 8 bits. The program places each bit in the least significant bit of one byte in the BMP pixel-data region. The payload begins with the two-byte `#*` signature, a four-byte extension field, and a four-byte file length, followed by the original secret-file bytes. Decoding reads this metadata, checks the signature and size, then reconstructs the secret file.

## Capacity
The image must provide at least 8 carrier bytes per payload byte. The payload is 8 metadata bytes plus the secret-file size, so the required carrier capacity is `(8 + secret_file_size) * 8` bytes after the BMP pixel-data offset.

## Limitations and security note
- Only uncompressed 24-bit BMP images are supported.
- This is steganography, not encryption: anyone who knows the method can extract the message. Encrypt sensitive data before hiding it.
- Re-saving the BMP through an image editor or converting it to JPEG can destroy the hidden data.
- This educational implementation stores a 32-bit file-size field; very large secret files are rejected.
