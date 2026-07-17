use std::pin::Pin;
use tonic::{transport::Server, Request, Response, Status, Streaming};
use tonic::codegen::tokio_stream::Stream;

pub mod magpi {
    tonic::include_proto!("magpi");
}

use magpi::{
    alert_service_server::{AlertService, AlertServiceServer},
    AlertMessage, Ack, AgentSignal, Command, CommandResult,
};

type CommandStream = Pin<Box<dyn Stream<Item = Result<Command, Status>> + Send>>;

#[derive(Default)]
pub struct AlertServiceImpl;

#[tonic::async_trait]
impl AlertService for AlertServiceImpl {
    async fn stream_alerts(
        &self,
        request: Request<Streaming<AlertMessage>>,
    ) -> Result<Response<Ack>, Status> {
        let mut stream = request.into_inner();
        let mut count: u64 = 0;

        while let Some(alert) = stream.message().await? {
            count += 1;
            println!(
                "[{}] rule={} pid={} comm={} filename={} msg={}",
                alert.severity, alert.rule, alert.pid, alert.comm, alert.filename, alert.message
            );
        }

        Ok(Response::new(Ack {
            success: true,
            message: format!("received {count} alerts"),
        }))
    }

    type CommandChannelStream = CommandStream;

    async fn command_channel(
        &self,
        _request: Request<Streaming<AgentSignal>>,
    ) -> Result<Response<Self::CommandChannelStream>, Status> {
        Err(Status::unimplemented(
            "command_channel not implemented in this stub server - see Python server",
        ))
    }

    async fn report_command_result(
        &self,
        _request: Request<CommandResult>,
    ) -> Result<Response<Ack>, Status> {
        Err(Status::unimplemented(
            "report_command_result not implemented in this stub server",
        ))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = "laptop-murg7st6.tailb54e14.ts.net:50051".parse()?;
    let service = AlertServiceImpl::default();

    println!("alert-server listening on {addr}");

    Server::builder()
        .add_service(AlertServiceServer::new(service))
        .serve(addr)
        .await?;

    Ok(())
}
