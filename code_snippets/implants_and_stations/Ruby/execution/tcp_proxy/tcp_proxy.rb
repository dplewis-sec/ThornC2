require 'socket'
require 'base64'
@interval = 5
@channel = Channel.new()
while true
  task = @channel.get_task()
  if (task != '') then
    puts task
    task_id = task.split(':')[0]
    host = task.split(':')[1]
    port = task.split(':')[2]
    output = nil
    loop do
      command = @channel.task_io("#{task_id}:get_command")
      if command == "close" then
        break
      elsif command == "connect" then
        s = TCPSocket.new host, port
        loop do
          if output != nil then
            chunk = @channel.task_io("#{task_id}:#{Base64.encode64(output)}")
            output = nil
          else
            chunk = @channel.task_io("#{task_id}:#{Base64.encode64('')}")
          end
          if chunk.length != 0 then
            input = Base64.decode64(chunk)
            if input.to_s == 'close' then
              puts "closing"
              break
            end
            s.send(input, 0)
          else
            output = s.recv_nonblock(0xFFFF) rescue nil
          end
        end
      end
      sleep @interval
    end
  end
  sleep @interval
end
