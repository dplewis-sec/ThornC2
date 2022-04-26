$pwd = `pwd`
require 'base64'
@interval = 5
@channel = Channel.new()
while true
  task = @channel.get_task()
  if (task != '') then
    task_id = verb = task.split(':')[0]
    verb = task.split(':')[1]
    if(verb == 'wd') then
      @channel.task_io("#{task_id}:#{Base64.encode64($pwd)}")
    elsif(verb == 'cd') then
      path = Base64.decode64(task.split(':')[2])
      $pwd = path
      @channel.task_io("#{task_id}:#{Base64.encode64($pwd)}")
    elsif(verb == 'ls') then
      path = task.split(':')[2]
      output = `ls -al "#{Base64.decode64(path)}"`.strip!
      @channel.task_io("#{task_id}:#{Base64.encode64(output)}")
    elsif(verb == 'up') then
      path = Base64.decode64(task.split(':')[2])
      $new_file = File.new(path,'w')
      loop do
        chunk = @channel.task_io("#{task_id}:#{''}")
        if chunk == '' then
          $new_file.close
          break
        end
        $new_file << Base64.decode64(chunk)
      end
      $new_file.close()
    elsif(verb == 'dl') then
      path = Base64.decode64(task.split(':')[2])
      File.open(path).each(nil, 1024) do |chunk|
        @channel.task_io("#{task_id}:#{Base64.encode64(chunk)}")
      end
      @channel.task_io("#{task_id}:")
    end
  end
  sleep @interval
end
