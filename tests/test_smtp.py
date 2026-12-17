import socket, subprocess, time, os, shutil
shutil.rmtree('/tmp/mvtest', ignore_errors=True)
os.makedirs('/tmp/mvtest')
p = subprocess.Popen(['/tmp/mailvault','--maildir','/tmp/mvtest','--smtp-port','2525','--imap-port','1143'])
time.sleep(1)
s = socket.create_connection(('127.0.0.1',2525), timeout=5)
f = s.makefile('rwb')
def rd(): return f.readline().decode()
print(rd())
f.write(b'EHLO test\r\n'); f.flush(); 
while True:
    line=rd(); print(line.strip())
    if not line.startswith('250-'): break
f.write(b'MAIL FROM:<a@b.com>\r\n'); f.flush(); print(rd().strip())
f.write(b'RCPT TO:<c@d.com>\r\n'); f.flush(); print(rd().strip())
f.write(b'DATA\r\n'); f.flush(); print(rd().strip())
f.write(b'Hello\r\n.\r\n'); f.flush(); print(rd().strip())
f.write(b'QUIT\r\n'); f.flush(); print(rd().strip())
s.close()
p.terminate()
# check message stored
files = []
for root,_,fs in os.walk('/tmp/mvtest/new'):
    files += fs
assert files, "no message stored"
print("SMTP test passed")
