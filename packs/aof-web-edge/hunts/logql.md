# LogQL hunts over GTFO records

GTFO pushes each record to Loki as one JSON line with the labels `service`, `engagement`, `component`,
`antex_state`, `signal_layer` and `fence_mode`. `| json` turns `data.path` into `data_path`.
Syntax not run against a live Loki.

Coverage limit: GTFO holds lead-up records only for clients ANTEX has raised, plus opt-in benign samples.
Run the Sigma rules on full web logs to see everyone else.

Made-up control pages:

    {service="gtfo"} | json | data_path =~ `(?i)/+[z_]*artx?(ex)?[-_]*(bogus|nonexist|no_?such|nullaction|probe[-_]?[0-9]).*`

ARTEX named in the user agent, without the unrelated names:

    {service="gtfo"} | json | data_ua =~ `(?i).*(^|[^a-z])(artex|artx)($|[^a-z]).*` | data_ua !~ `(?i).*artex-(detector|assessment).*`

Clients with the most different paths in ten minutes:

    topk(20, count by (client) (count by (client, data_path) (count_over_time({service="gtfo"} | json | data_path != "" [10m]))))

Then export the lead-up records for one client and run `agent_shape.py`, which checks order and timing that LogQL cannot.
