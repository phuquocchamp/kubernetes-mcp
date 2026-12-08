//! Map core errors onto MCP tool results.

use kubernetes_core::CoreError;
use rmcp::{
    ErrorData,
    handler::server::tool::IntoCallToolResult,
    model::{CallToolResponse, CallToolResult, ContentBlock},
};

/// Error branch of every tool: a tool result with `isError: true` whose text
/// is JSON `{code, message, hint, retryable, details}`, so the model can read
/// and act on it.
#[derive(Debug)]
pub struct ToolFailure(pub CoreError);

impl From<CoreError> for ToolFailure {
    fn from(e: CoreError) -> Self {
        tracing::warn!(code = ?e.code, error = %e, "tool failed");
        Self(e)
    }
}

impl IntoCallToolResult for ToolFailure {
    fn into_call_tool_result(self) -> Result<CallToolResponse, ErrorData> {
        let text = serde_json::to_string(&self.0).unwrap_or_else(|_| self.0.to_string());
        Ok(CallToolResult::error(vec![ContentBlock::text(text)]).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kubernetes_core::Code;

    #[test]
    fn error_result_is_json_the_model_can_read() {
        let e = CoreError::new(Code::PolicyDenied, "no")
            .hint("ask")
            .retryable(false);
        let r = ToolFailure(e).into_call_tool_result().unwrap();
        let CallToolResponse::Complete(r) = r else {
            panic!("expected a complete result")
        };
        assert_eq!(r.is_error, Some(true));
        let text = serde_json::to_string(&r.content).unwrap();
        assert!(
            text.contains("POLICY_DENIED") && text.contains("ask"),
            "{text}"
        );
    }
}
