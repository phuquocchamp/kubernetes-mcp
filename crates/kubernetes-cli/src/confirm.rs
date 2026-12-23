//! Confirmation of danger commands. The CLI has no MCP dialog: `--confirm` is the flag path,
//! a retyped object name at a terminal is the terminal path (never on prod). Both go through core's constructors.

use kubernetes_core::{Code, Confirmed, CoreError, Guard, Plan, needs_confirmation};

/// Asks the human; returns what they typed. Only given when stdin and stderr are terminals.
pub type Ask<'a> = &'a dyn Fn(&Plan) -> std::io::Result<String>;

pub fn decide(
    guard: &Guard,
    plan: Plan,
    (flag, plan_hash): (bool, Option<&str>),
    ask: Option<Ask<'_>>,
) -> Result<Confirmed<Plan>, CoreError> {
    if flag {
        return Confirmed::by_flag(plan, guard, plan_hash).map_err(|e| {
            if e.is(Code::PolicyDenied) {
                e.hint("kx does not change prod contexts. The user must approve in the MCP confirmation dialog or run the change themselves. Do not retry; tell the user.")
            } else {
                e.hint("the plan is on stdout; show it to the user, and only after they approve run the same command again with --confirm --plan-hash and details.plan_hash")
            }
        });
    }
    let Some(ask) = ask else {
        let mut e = needs_confirmation(&plan, "the CLI has no confirmation dialog");
        e = e.hint(if plan.prod {
            "prod context: kx does not change prod contexts. The user must approve in the MCP confirmation dialog or run the change themselves. Do not retry; tell the user."
        } else {
            "show the plan on stdout to the user; only after they approve, run the same command again with --confirm --plan-hash and the plan_hash of the plan"
        });
        return Err(e);
    };
    match ask(&plan) {
        Ok(typed) if typed.trim() == plan.confirm_token() => Confirmed::by_terminal(plan, guard),
        Ok(_) => Err(CoreError::denied(format!(
            "the retyped name did not match; {} of {} was not approved",
            plan.action,
            plan.target_label()
        ))
        .hint("do not retry; ask the user what to do instead")),
        Err(e) => Err(CoreError::denied(format!("no answer was read: {e}"))
            .hint("do not retry; ask the user what to do instead")),
    }
}

/// The terminal prompt: the plan and the name to retype, on stderr; the answer from stdin.
pub fn ask_on_terminal(plan: &Plan) -> std::io::Result<String> {
    use std::io::Write;
    let mut err = std::io::stderr();
    writeln!(err, "{}", plan.prompt())?;
    write!(err, "> ")?;
    err.flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kubernetes_core::{Code, Config, ConfirmPath, PlanTarget};

    fn guard() -> Guard {
        let cfg = Config::from_lookup(|k| {
            (k == "KUBERNETES_CONTEXTS").then(|| "*prod*:danger:prod, *:danger".into())
        })
        .unwrap();
        Guard::new(&cfg)
    }

    fn plan(ctx: &str) -> Plan {
        Plan::new(
            &guard(),
            PlanTarget {
                context: ctx.into(),
                server: "https://k".into(),
                group: "apps".into(),
                version: "v1".into(),
                kind: "Deployment".into(),
                namespace: Some("shop".into()),
                name: "api".into(),
                uid: None,
                resource_version: None,
            },
            "delete",
        )
    }

    #[test]
    fn without_flag_or_terminal_the_plan_needs_confirmation() {
        let e = decide(&guard(), plan("stg"), (false, None), None).unwrap_err();
        assert!(e.is(Code::NeedsConfirmation));
        assert!(e.hint.as_deref().unwrap().contains("--confirm"));
        assert_eq!(e.details.as_ref().unwrap()["target"], "Deployment shop/api");
    }

    #[test]
    fn flag_is_accepted_off_prod_and_denied_on_prod() {
        let h = plan("stg").hash();
        let ok = decide(&guard(), plan("stg"), (true, Some(&h)), None).unwrap();
        assert_eq!(ok.path(), ConfirmPath::Flag);
        let hp = plan("prod-eks").hash();
        let e = decide(&guard(), plan("prod-eks"), (true, Some(&hp)), None).unwrap_err();
        assert!(e.is(Code::PolicyDenied));
    }

    #[test]
    fn flag_without_the_matching_hash_prints_the_plan_again() {
        for given in [None, Some("0000000000000000")] {
            let e = decide(&guard(), plan("stg"), (true, given), None).unwrap_err();
            assert!(e.is(Code::NeedsConfirmation), "{given:?}");
            assert_eq!(e.details.as_ref().unwrap()["plan_hash"], plan("stg").hash());
        }
    }

    #[test]
    fn typed_name_is_the_terminal_path_and_never_on_prod() {
        let ask = |_: &Plan| Ok("api\n".to_owned());
        let ok = decide(&guard(), plan("stg"), (false, None), Some(&ask)).unwrap();
        assert_eq!(ok.path(), ConfirmPath::Terminal);
        // An agent can fake a terminal, so a typed name must not approve a prod change.
        let e = decide(&guard(), plan("prod-eks"), (false, None), Some(&ask)).unwrap_err();
        assert!(e.is(Code::PolicyDenied));
    }

    #[test]
    fn wrong_name_or_read_failure_is_denied() {
        let wrong = |_: &Plan| Ok("nope".to_owned());
        let e = decide(&guard(), plan("stg"), (false, None), Some(&wrong)).unwrap_err();
        assert!(e.is(Code::PolicyDenied));
        let broken = |_: &Plan| Err(std::io::Error::other("closed"));
        let e = decide(&guard(), plan("stg"), (false, None), Some(&broken)).unwrap_err();
        assert!(e.is(Code::PolicyDenied));
    }

    #[test]
    fn flag_wins_over_the_prompt() {
        let ask = |_: &Plan| panic!("must not prompt when the flag is given");
        let e = decide(&guard(), plan("prod-eks"), (true, Some("x")), Some(&ask)).unwrap_err();
        assert!(e.is(Code::PolicyDenied));
    }
}
