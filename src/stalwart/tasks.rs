//! Registry tasks: backups and DNS publication. A completed task disappears
//! from the server.
//! A failed read cannot establish that the task is gone.
use super::*;
use registry::schema::structs::TaskStatus;
use std::task::Poll;

/// Only terminal task states can leave the polling loop.
#[derive(Debug, PartialEq, Eq)]
pub enum TaskOutcome {
    Failed(String),
    Finished,
}

impl Stalwart {
    pub fn start_backup(&self) -> Result<Id<Task>> {
        let task = json!({"@type": "StoreMaintenance", "maintenanceType": "backup"});
        id_in(Task::NAME, &self.set(Task::NAME, Change::Create(task))?)
    }

    pub fn wait_for_backup(&self, id: Id<Task>) -> Result<TaskOutcome> {
        self.wait_for_task(id, "Stalwart's backup", 6 * 3600)
    }

    /// Waits until the task finishes or fails, for at most `secs` seconds.
    pub fn wait_for_task(&self, id: Id<Task>, what: &str, secs: u64) -> Result<TaskOutcome> {
        wait_for_outcome(what, secs, || {
            let reply = self.call(json!([["x:Task/get",{"ids":[id.to_string()]},"0"]]))?;
            status(&reply, id)
        })
    }

    pub fn backup_tasks(&self) -> Result<Vec<Id<Task>>> {
        let reply = self.call(json!([["x:Task/get",{"ids":null},"0"]]))?;
        list_in(Task::NAME, &reply)?
            .iter()
            .filter(|t| t["@type"] == "StoreMaintenance" && t["maintenanceType"] == "backup")
            .map(|t| id_in(Task::NAME, t))
            .collect()
    }
}

/// Only a confirmed terminal state ends the wait. A transport or decoding
/// error leaves the task running and remains available as the timeout reason.
fn wait_for_outcome(what: &str, secs: u64, mut poll: impl FnMut() -> Result<Poll<TaskOutcome>>) -> Result<TaskOutcome> {
    system::wait_for(what, secs, || match poll()? {
        Poll::Pending => Err("running".into()),
        Poll::Ready(outcome) => Ok(outcome),
    })
}

fn status(reply: &[Value], id: Id<Task>) -> Result<Poll<TaskOutcome>> {
    let answer = reply.first().ok_or("x:Task/get: missing answer")?;
    let tasks = answer["list"].as_array().ok_or("x:Task/get: missing list")?;
    match tasks.as_slice() {
        [] if answer["notFound"] == json!([id.to_string()]) => Ok(Poll::Ready(TaskOutcome::Finished)),
        [t] if id_in::<Task>(Task::NAME, t)? == id && (answer["notFound"].is_null() || answer["notFound"] == json!([])) => {
            let state: TaskStatus =
                serde_json::from_str(&t["status"].to_string()).map_err(|e| format!("x:Task/get: task {id} status: {e}"))?;
            match state {
                TaskStatus::Pending(_) | TaskStatus::Retry(_) | TaskStatus::Stalled(_) => Ok(Poll::Pending),
                TaskStatus::Failed(failure) => Ok(Poll::Ready(TaskOutcome::Failed(failure.failure_reason))),
            }
        }
        _ => Err(format!("x:Task/get: incomplete response for task {id}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn polling_retries_incomplete_reads_until_a_terminal_result() {
        let id = Id::parse("b").unwrap();
        for state in ["Pending", "Retry", "Stalled"] {
            let running = json!({"list":[{"id":"b","status":{"@type":state}}]});
            assert_eq!(status(&[running], id), Ok(Poll::Pending));
        }
        let failed = json!({"list":[{"id":"b","status":{"@type":"Failed","failedAt":"2026-01-01T00:00:00Z","failureReason":"disk full"}}]});
        assert_eq!(status(&[failed], id), Ok(Poll::Ready(TaskOutcome::Failed("disk full".into()))));
        assert!(status(&[json!({"list":[{"id":"b","status":{"failedAt":"bad"}}]})], id).is_err());
        let mut reads = [Err("HTTP 503".to_string()), Ok(json!({"list":[]})), Ok(json!({"list":[],"notFound":["b"]}))].into_iter();
        let outcome = wait_for_outcome("test", 10, || status(&[reads.next().unwrap()?], id));
        assert_eq!(outcome, Ok(TaskOutcome::Finished));
    }

    #[test]
    fn only_a_confirmed_absence_finishes_a_task() {
        let id = Id::parse("b").unwrap();
        assert!(status(&[], id).is_err());
        assert!(status(&[json!({"list":[]})], id).is_err());
        assert!(matches!(status(&[json!({"list":[],"notFound":["b"]})], id), Ok(Poll::Ready(TaskOutcome::Finished))));
    }
}
