"""Loopback only. The tunnel sends /faucet directly to the existing claim service."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

FILES = {"index.html":"text/html; charset=utf-8","style.css":"text/css",
         "wordmark.png":"image/png","arxonlogo.webp":"image/webp",
         "jakarta.woff2":"font/woff2","readex.woff2":"font/woff2","NOTICES.txt":"text/plain",
         **{k+".js":"application/javascript" for k in ("app","vendor","ui")}}

class Handler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.do_GET()
    def do_GET(self):
        path=urlsplit(self.path).path
        name=path[1:] or "index.html"
        if name not in FILES or not Path(name).is_file():
            self.send_error(404)
            return
        data=Path(name).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type",FILES[name])
        self.send_header("Content-Length",str(len(data)))
        self.send_header("Cache-Control","no-cache")
        self.send_header("X-Content-Type-Options","nosniff")
        self.end_headers()
        if self.command=="GET":
            self.wfile.write(data)
    def log_message(self,*args):
        pass

if __name__=="__main__":
    ThreadingHTTPServer(("127.0.0.1",18782),Handler).serve_forever()
