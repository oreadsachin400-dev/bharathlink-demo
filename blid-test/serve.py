"""Serve only the generated TEST page, without a directory listing or storage."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

page = Path(__file__).with_name('dist').joinpath('index.html').read_bytes()
if b'fsdusofbpwdrdvgexxyw.supabase.co' not in page or b'blid_test_profile_v2' not in page:
    raise RuntimeError('Build the TEST profile first')


mobile = Path(__file__).with_name('dist').joinpath('phase1b.html').read_bytes()
devices = Path(__file__).with_name('dist').joinpath('phase1c.html').read_bytes()
sim = Path(__file__).with_name('dist').joinpath('phase1d.html').read_bytes()
calls = Path(__file__).with_name('dist').joinpath('phase2a.html').read_bytes()

class Page(BaseHTTPRequestHandler):
    def do_HEAD(self):
        if self.path not in ('/', '/index.html', '/check', '/phase1b', '/phase1c', '/phase1d', '/phase2a'):
            self.send_error(404)
            return False
        self.content = calls if self.path == '/phase2a' else sim if self.path == '/phase1d' else devices if self.path == '/phase1c' else mobile if self.path == '/phase1b' else page
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Length', str(len(self.content)))
        self.end_headers()
        return True

    def do_GET(self):
        if self.do_HEAD():
            self.wfile.write(self.content)

    def log_message(self, *args):
        pass


if __name__ == '__main__':
    ThreadingHTTPServer(('0.0.0.0', 3000), Page).serve_forever()
