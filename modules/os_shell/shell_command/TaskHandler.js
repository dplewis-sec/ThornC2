//Shell Command Task Handler Constructor
export class TaskHandler {
  constructor(task) {
    this.task = task
  }
  getTask = async function (req, res) {
    let payload = JSON.parse(this.task.parameters).command
    let instruction = Buffer.from(payload).toString('base64')
    //add our task id to the payload
    instruction = `${this.task.id}:${instruction}`
    res.send(instruction)
  }
  taskIO = async function (req, res) {
    console.log(`Task:${this.task.id} reponded with ${Buffer.from(req.body, 'base64').toString('utf8')}`);
    let task_io = db.prepare(`UPDATE tasks SET (output, completed_at) = ($output, $completed_at) WHERE id = $task_id`)
    task_io.run({ task_id: this.task.id, output: Buffer.from(req.body, 'base64').toString('utf8'), completed_at: Date.now() })
    res.type('text/plain').send('success')
    delete active_implant_handlers[this.task.id]
  }
}

