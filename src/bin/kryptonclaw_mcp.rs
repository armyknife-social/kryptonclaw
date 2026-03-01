use anyhow::Result;
use rmcp::transport::stdio;
use rmcp::ServiceExt;
use kryptonclaw::mcp::server::KryptonclawMcpServer;

#[tokio::main]
async fn main() -> Result<()> {
    let work_dir = std::env::current_dir()?;
    let server = KryptonclawMcpServer::new(work_dir);

    let service = server
        .serve(stdio())
        .await
        .map_err(|e| anyhow::anyhow!("MCP server error: {}", e))?;

    service
        .waiting()
        .await
        .map_err(|e| anyhow::anyhow!("MCP service error: {}", e))?;

    Ok(())
}
