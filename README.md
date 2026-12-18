# SimpleFTP-Ounce

A minimal anonymous FTP server for Switch 2 homebrew on kaiHEN.

1. Copy SimpleFTP.nro to sdmc:/switch/SimpleFTP/SimpleFTP.nro.
2. Launch it from hbmenu. The server starts immediately on TCP port 5000.
3. Connect to the displayed address using passive FTP and anonymous login.
   Use any password if prompted. Press + to exit.

The root is the entire SD card. Use only on a trusted private LAN. FTP is
unencrypted. Anyone on the same subnet can download, add or replace files
while the app is running. There is no background service or configuration.

Supports up to four sessions, PASV/EPSV, directory listing and creation,
binary uploads and downloads, and download resume. No deletion, active
mode, TLS or upload resume. Uploads need space for the entire new file.

## WinSCP

Use UTF-8 file names and automatic MLSD listings. The server reports UTC
modification times when available. FAT does not store Unix ownership or mode
bits. The FTP view shows ftp:ftp with 0644 for files and 0755 for directories.
These are display values, not access controls. Names with invalid UTF-8 bytes
are omitted to avoid changing the encoding of the entire listing.

## Build

Install devkitA64 and ounce-devkit, set DEVKITPRO and run make.
Built against ounce-devkit 20261117. Console operation and throughput
have not been verified on hardware.

## Windows loopback test

Use MinGW-w64 with POSIX threads and Python 3. The test build only binds
127.0.0.1 and serves a temporary directory.

    windres test.rc -O coff -o test.res
    gcc -std=gnu11 -O3 -Wall -Wextra -Werror main.c test.res -o test.exe -lws2_32 -pthread
    python test_ftp.py
