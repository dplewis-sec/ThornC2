//File Download Task Handler Constructor
import fs from 'fs'

async function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

export class TaskHandler {
  constructor(task) {
    this.task = task
    this.local_file_path = JSON.parse(this.task.parameters).local_file_path
    this.remote_file_path = JSON.parse(this.task.parameters).remote_file_path
    console.log(`Filepath: ${this.local_file_path}`)
    this.filename = this.local_file_path.split('/').pop()
    //create variable for current data chunk
    this.chunk = ''
    this.chunknum = 0
    //create boolean to see if file is open
    this.file_is_open = true
    //create readable file stream from filepath
    this.file = fs.createReadStream(this.local_file_path, {
      highWaterMark: 1024
    })
    this.file.on("data", (data) => {
      this.chunk = data.toString('base64')
      this.file.pause()
    })
    this.file.on("close", () => {
      this.file_is_open = false
    })
  }
  getTask = async function (req, res) {
    let instruction = Buffer.from(`${this.remote_file_path}/${this.filename}`).toString('base64')
    //add our task id to the payload
    instruction = `${this.task.id}:up:${instruction}`
    res.send(instruction)
  }
  taskIO = async function (req, res) {
    // if this.chunk is empty, then we have reached the end of the file
    if (!this.file_is_open) {
      if (this.chunk == '') {
        this.task.output = `Uploaded file: ${this.filename}`
        this.task.completed_at = Date.now();
        let task_io = db.prepare(`UPDATE tasks SET (output, completed_at) = ($output, $completed_at) WHERE id = $task_id`)
        task_io.run({ task_id: this.task.id, output: this.task.output, completed_at: this.task.completed_at })
        io('upload_complete', this.task)
        res.type('text/plain').send('')
        delete active_implant_handlers[this.task.id]
      } else {
        res.type('text/plain').send(this.chunk)
        this.chunk = ''
      }
    } else {
      //send chunk to implant
      await sleep(5)
      // console.log(`Chunk ${this.chunknum} sent`)
      res.type('text/plain').send(this.chunk)
      this.chunk = ''
      this.file.resume()
    }
  }
}

