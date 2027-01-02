# Binary Digits #

## Overview ##

Difficulty: Easy

Category: [Forensics](../)

Tags: `#forensics`

## Description ##

This file doesn't look like much... just a bunch of 1s and 0s. But maybe it's not just random noise. Can you recover anything meaningful from this?

Download the file here.

## Approach ##

Inspecting the provided `digits.bin` file with `hexdump` we see stream of `1`'s and `0`'s ASCII characters, which is somewhat unsurprising given the challenge name and description.

    $ hd digits.bin 
    00000000  31 31 31 31 31 31 31 31  31 31 30 31 31 30 30 30  |1111111111011000|
    00000010  31 31 31 31 31 31 31 31  31 31 31 30 30 30 30 30  |1111111111100000|
    00000020  30 30 30 30 30 30 30 30  30 30 30 31 30 30 30 30  |0000000000010000|
    00000030  30 31 30 30 31 30 31 30  30 31 30 30 30 31 31 30  |0100101001000110| 
    00000040  30 31 30 30 31 30 30 31  30 31 30 30 30 31 31 30  |0100100101000110|
    00000050  30 30 30 30 30 30 30 30  30 30 30 30 30 30 30 31  |0000000000000001|
      .
      .
      .

First task is to convert the "binary" character string to true binary byte values that correspond to the string. A quick python script was created to read the entire file 8 characters at a time, converting the 8 characters to bits, constructing a byte to write to a new output file.

    #!/usr/bin/env python3
    
    import sys
    
    # open the soure file to read and convert its contents
    with open("digits.bin", "r") as digits_file:
      # write conversion to binary output file
      with open("output.bin", "wb") as output_file:
        valid = True
        while valid:
          # read eight characters at a time to convert to a numerical byte
          byte_value = 0
          byte_bit_string = digits_file.read(8)
          if not byte_bit_string:
            # end of file
            break
          # for each bit in the current byte
          for bit in byte_bit_string:
            if bit == '0' or bit == '1':
              # shift up previous bits and append the new bit
              byte_value = (byte_value << 1) | (0 if bit == '0' else 1)
            else:
              print("ERROR: invalid bit value found")
              valid = False
          output_file.write(byte_value.to_bytes(1, byteorder='little'))

Inspecting the resultant `output.bin` file created we see a telltale [JPEG File Interchange Format (JFIF)](https://en.wikipedia.org/wiki/JPEG_File_Interchange_Format) file signature.

    $ hd output.bin
    00000000  ff d8 ff e0 00 10 4a 46  49 46 00 01 01 00 00 01  |......JFIF......|
    00000010  00 01 00 00 ff db 00 43  00 08 06 06 07 06 05 08  |.......C........|
    00000020  07 07 07 09 09 08 0a 0c  14 0d 0c 0b 0b 0c 19 12  |................|
    00000030  13 0f 14 1d 1a 1f 1e 1d  1a 1c 1c 20 24 2e 27 20  |........... $.' |
    00000040  22 2c 23 1c 1c 28 37 29  2c 30 31 34 34 34 1f 27  |",#..(7),01444.'|
    00000050  39 3d 38 32 3c 2e 33 34  32 ff db 00 43 01 09 09  |9=82<.342...C...|
      .
      .
      .

A quick confirmation with the Linux `file` command to determine the type:

    $ file output.bin 
    output.bin: JPEG image data, JFIF standard 1.01, aspect ratio, density 1x1, segment length 16, baseline, precision 8, 800x500, components 3

## Solution ##

Viewing the resultant `output.bin` file generated in an image viewer presents the flag value in the image.

![Binary Digits Flag (Image)](./binary_output_jpeg_flag.png)

Where the actual flag value has been redacted for the purposes of this write up.

(Having missed the picoCTF-2026 event, I'm still slowly working my way through the challenges in my own time - by this time picoCTF has moved its new CyLab Security Academy home)
