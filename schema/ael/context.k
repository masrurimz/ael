"""Context — Workspace framing (`System`, `Term`).

Introduces the system's identity, purpose, central design, scope, and canonical domain vocabulary
before the four specification facets (Intent, Architecture, Behavior, Reasoning).

Both declarations are anonymous, optional, and cannot be referenced via `ael.ref` or bound via
`impl.Bind`. Declare at most one `System` per workspace and as many `Term`s as needed.
"""

schema System(Documented):
    """System identity, purpose, design, and scope (at most one).

    Examples
    --------
    ```kcl
    import ael

    ael.System {
        title = "Gorilla Mux"
        statement = "HTTP request router and URL matcher for Go net/http services."
        description = \"\"\"
        Matches incoming requests against ordered routes using path templates,
        hosts, headers, and query predicates, and builds URLs in reverse from named routes.
        \"\"\"
    }
    ```
    """
    description?: str # Central design, mental model, and what is in or out of scope.

    check:
        len(title.strip()) > 0, "System title must be non-blank"
        len(statement.strip()) > 0, "System statement must be non-blank"
        len(description.strip()) > 0 if description is not Undefined and description is not None, "System description must be non-blank when set"
        len(rationale.strip()) > 0 if rationale is not Undefined and rationale is not None, "System rationale must be non-blank when set"

schema Term(Documented):
    """Canonical domain term (repeatable).

    Examples
    --------
    ```kcl
    import ael

    ael.Term {
        title = "Reverse routing"
        statement = "Building a concrete URL path from a named route and parameter values."
        avoid = ["URL formatting", "link generation"]
    }
    ```
    """
    avoid?: [str] # Confused synonyms to avoid for this concept (per-concept guidance, not global bans).

    check:
        len(title.strip()) > 0, "Term title must be non-blank"
        len(statement.strip()) > 0, "Term statement must be non-blank"
        len(description.strip()) > 0 if description is not Undefined and description is not None, "Term description must be non-blank when set"
        len(rationale.strip()) > 0 if rationale is not Undefined and rationale is not None, "Term rationale must be non-blank when set"
        all a in avoid { len(a.strip()) > 0 } if avoid is not Undefined and avoid is not None, "Term avoid entries must be non-blank"
