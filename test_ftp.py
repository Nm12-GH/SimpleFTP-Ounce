"""Windows loopback integration tests. Build test.exe with MinGW first."""
import ftplib
import io
import os
import socket
import struct
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

def client():
    f = ftplib.FTP(timeout=10)
    f.connect("127.0.0.1", 5000)
    f.login()
    return f

def denied(fn):
    try:
        fn()
    except ftplib.error_perm:
        return
    raise AssertionError("expected FTP denial")

def roundtrip(i):
    with client() as f:
        name = f"test {i}.bin"
        data = os.urandom(8*1024*1024+751)
        f.storbinary("STOR "+name, io.BytesIO(data), 262144)
        assert f.size(name)==len(data)
        result = io.BytesIO()
        f.retrbinary("RETR "+name, result.write, 262144)
        assert result.getvalue()==data
        result = io.BytesIO()
        f.retrbinary("RETR "+name, result.write, rest=7000000)
        assert result.getvalue()==data[7000000:]

with tempfile.TemporaryDirectory() as folder:
    p = subprocess.Popen([str(Path("test.exe").resolve())], cwd=folder,
                         stdout=subprocess.PIPE)
    try:
        assert p.stdout.readline().strip()==b"ready"
        with ftplib.FTP(timeout=5) as f:
            f.connect("127.0.0.1", 5000)
            denied(lambda: f.pwd())
            denied(lambda: f.login("other","bad"))
            f.login()
            assert f.pwd()=="/"
            for path in ("../x", "/../outside","sdmc:/file","..\\bad","/.simpleftp-hidden"):
                denied(lambda: f.sendcmd("STOR "+path))
            denied(lambda: f.sendcmd("PORT 127,0,0,1,1,1"))
            f.mkd("folder")
            f.cwd("folder")
            assert f.pwd()=="/folder"
            for data in (b"",b"abcdef",b"updated"):
                f.storbinary("STOR file.txt",io.BytesIO(data))
                assert (Path(folder)/"share/folder/file.txt").read_bytes()==data
            data_socket = f.transfercmd("STOR file.txt")
            data_socket.sendall(b"x"*65536)
            data_socket.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("HH",1,0))
            data_socket.close()
            try:
                f.voidresp()
            except ftplib.error_temp as e:
                assert str(e).startswith("426")
            else:
                raise AssertionError("reset accepted as successful upload")
            assert (Path(folder)/"share/folder/file.txt").read_bytes()==b"updated"
            assert "file.txt" in f.nlst()
            assert dict(f.mlsd())["file.txt"]["size"]=="7"
            lines=[]
            f.retrlines("LIST", lines.append)
            assert "file.txt" in lines[0]
            f.cwd("..")
            assert f.pwd()=="/"
            assert f.sendcmd("EPSV").startswith("229")
            with ThreadPoolExecutor(3) as pool:
                list(pool.map(roundtrip,range(3)))
        assert not list((Path(folder)/"share").glob(".simpleftp-*"))
        print("PASS: anonymous, path isolation, PASV, EPSV negotiation, LIST/MLSD, overwrite, reset rollback, empty file, 3 concurrent 8 MiB transfers, REST")
    finally:
        p.terminate()
        p.wait()
