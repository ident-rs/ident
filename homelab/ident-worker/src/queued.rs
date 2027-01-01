use std::rc::Rc;

use ident_base::{b64url_decode, b64url_encode};
use ident_host::{
    BackupPlace, CommandError, Deployment, OutboxError, Tried, followup_wait, run_command,
    run_followup, run_notice,
};
use js_sys::{Array, ArrayBuffer, Promise, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::{JsFuture, future_to_promise};

use crate::backups::{backups, commit};
use crate::fetch::{addressed, now, operated, pageless, stated};
use crate::followups::{FOLLOWUP_QUEUE, Fate, fate, last};
use crate::js::{
    self, ExecutionContext, Message, MessageBatch, Sender, console_error, console_log,
};
use crate::logouts::{LOGOUT_QUEUE, LOGOUT_RETRIES, LOGOUT_RETRY_SECS};
use crate::operator::COMMAND_QUEUE;
use crate::restoring;
use crate::shell::{ANSWERS, WorkerMailer, WorkerShell, binding};
use crate::webcrypto::object;

#[cfg_attr(not(feature = "hasher"), wasm_bindgen::prelude::wasm_bindgen(js_name = queue))]
pub fn run_batch(batch: MessageBatch, env: JsValue, ctx: ExecutionContext) -> Promise {
    future_to_promise(async move {
        let name = batch.queue();
        if name == FOLLOWUP_QUEUE {
            followups(&batch, &env, ctx).await;
        } else if name == LOGOUT_QUEUE {
            notices(&batch, &env, ctx).await;
        } else if name == COMMAND_QUEUE {
            commands(&batch, &env, ctx).await;
        } else {
            console_error(&format!("nothing runs for the queue {name:?}"));
            batch.retry_all();
        }
        Ok(JsValue::UNDEFINED)
    })
}

async fn followups(batch: &MessageBatch, env: &JsValue, ctx: ExecutionContext) {
    say_last(batch);
    let ready = ready(env, ctx).await;
    if let Err(refused) = &ready {
        console_error(&format!("no followup runs: {refused}"));
    }
    let ready = ready.map(|(shell, deployment)| (shell.with_mailer(mailer(env)), deployment));
    for message in batch.messages().iter() {
        let message: Message = message.unchecked_into();
        let sealed = sealed(&message.body());
        let answer = match &ready {
            Ok((shell, deployment)) => run_followup(shell, deployment, &sealed).await,
            Err(_) => Err(OutboxError::Unavailable),
        };
        settle(&message, &sealed, answer);
    }
}

async fn notices(batch: &MessageBatch, env: &JsValue, ctx: ExecutionContext) {
    let ready = ready(env, ctx).await.map(Rc::new);
    if let Err(refused) = &ready {
        console_error(&format!("no logout notice is sent: {refused}"));
    }
    let ready = ready.ok();
    let runs = Array::new();
    for message in batch.messages().iter() {
        let message: Message = message.unchecked_into();
        let ready = ready.clone();
        runs.push(&future_to_promise(async move {
            let tried = match ready.as_deref() {
                Some((shell, deployment)) => {
                    let sealed = sealed(&message.body());
                    run_notice(shell, deployment, &sealed, message.attempts()).await
                }
                None => Tried::Again(LOGOUT_RETRY_SECS),
            };
            match tried {
                Tried::Done => message.ack(),
                Tried::Again(wait) => again(&message, wait),
            }
            Ok(JsValue::UNDEFINED)
        }));
    }
    let _ = JsFuture::from(Promise::all_settled(&runs)).await;
}

async fn commands(batch: &MessageBatch, env: &JsValue, ctx: ExecutionContext) {
    let ready = match ready(env, ctx).await {
        Ok((shell, _)) => operated(env)
            .await
            .map(|(core, asked)| (shell, core, asked)),
        Err(refused) => Err(refused),
    };
    let (address, held, commit) = (addressed(env).ok(), backups(env), commit(env));
    let place = address.as_ref().zip(held.as_ref());
    let place = place.map(|(address, (store, recipient))| BackupPlace {
        store,
        recipient,
        address,
        commit: &commit,
    });
    if let Err(refused) = &ready {
        console_error(&format!("no command of the operator runs: {refused}"));
    }
    for message in batch.messages().iter() {
        let message: Message = message.unchecked_into();
        let Ok((shell, core, asked)) = &ready else {
            message.retry();
            continue;
        };
        let body = message.body().as_string().unwrap_or_default();
        let sealed = b64url_decode(&body).unwrap_or_default();
        match run_command(shell, core, asked, place, &sealed).await {
            Ok(answer) => {
                console_log("a command of the operator was answered");
                answered(env, &answer).await;
                message.ack();
            }
            Err(error @ (CommandError::Newer | CommandError::Unavailable)) => {
                console_error(&format!("a command of the operator did not run: {error:?}"));
                message.retry();
            }
            Err(error) => {
                console_error(&format!(
                    "a command of the operator has no answer: {error:?}"
                ));
                message.ack();
            }
        }
    }
}

async fn answered(env: &JsValue, answer: &[u8]) {
    let queue = binding::<Sender>(env, ANSWERS);
    let given = async {
        let queue = queue.ok_or_else(|| js::Error::new("no binding"))?;
        let how = object(&[("contentType", "text".into())])?;
        JsFuture::from(queue.queue_text(&b64url_encode(answer), &how)?).await?;
        js::Result::Ok(())
    };
    if given.await.err().is_some() {
        console_error("the answer to a command of the operator was not queued");
    }
}

fn again(message: &Message, wait: u32) {
    let attempts = message.attempts();
    if attempts > LOGOUT_RETRIES {
        console_error(&format!(
            "a logout notice is lost: it failed at delivery {attempts}, its last"
        ));
    }
    put_off(message, wait);
}

fn put_off(message: &Message, wait: u32) {
    let put_off = object(&[("delaySeconds", wait.into())])
        .and_then(|how| message.retry_in(&how).map_err(js::Error::from));
    if let Err(_refused) = put_off {
        message.retry();
    }
}

async fn ready(env: &JsValue, ctx: ExecutionContext) -> Result<(WorkerShell, Deployment), String> {
    let deployment = pageless(env)?;
    let shell = WorkerShell::clientless(env, ctx, now()).await;
    let shell = shell.map_err(|error| format!("the secrets are refused: {error:?}"))?;
    restoring::ready(&shell, env).await?;
    Ok((shell, deployment))
}

fn say_last(batch: &MessageBatch) {
    for message in batch.messages().iter() {
        let attempts = message.unchecked_into::<Message>().attempts();
        if last(attempts) {
            console_error(&format!(
                "a followup is at delivery {attempts}, its last: it is lost unless this one carries it out"
            ));
        }
    }
}

fn settle(message: &Message, sealed: &[u8], answer: Result<(), OutboxError>) {
    let attempts = message.attempts();
    match fate(answer, attempts, followup_wait(sealed, attempts, now())) {
        Fate::Finished => message.ack(),
        Fate::Again(wait) => {
            console_error(&format!(
                "a followup failed at delivery {attempts} and is asked for again"
            ));
            put_off(message, wait);
        }
        Fate::Lost => {
            console_error(&format!(
                "a followup is lost: it failed at delivery {attempts}, its last"
            ));
            message.ack();
        }
    }
}

fn mailer(env: &JsValue) -> WorkerMailer {
    match stated(env) {
        Ok(settings) => WorkerMailer::new(env, settings.from, settings.service, settings.at),
        Err(refused) => {
            console_error(&format!("no mail is sent: {refused}"));
            WorkerMailer::none()
        }
    }
}

fn sealed(body: &JsValue) -> Vec<u8> {
    if body.is_instance_of::<ArrayBuffer>() || body.is_instance_of::<Uint8Array>() {
        Uint8Array::new(body).to_vec()
    } else {
        Vec::new()
    }
}
