//HTTP Demo Channel Component Handler
import fs from 'fs'
export class ComponentHandler {
  constructor(component) {
    this.component = component
  }
  getComponent = async function (req, res) {
    let implant_id = JSON.parse(this.task.parameters).implant_id
    fs.readFile('./http_demo_channel.rb', function(err, code){
      code = code.replace('{{IMP_ID}}', implant_id)
      res.send(code)
    })
  }
}

