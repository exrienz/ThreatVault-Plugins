import polars as pl

VAPT_COLUMNS = [
    "cve",
    "risk",
    "host",
    "port",
    "name",
    "description",
    "remediation",
    "evidence",
    "vpr_score",
]


def process(file: bytes, file_type: str) -> pl.DataFrame:
    # ThreatVault backend passes the file extension ("csv"), while
    # repo-side callers pass the MIME type ("text/csv"). Accept both.
    if file_type.lower() not in ("csv", "text/csv"):
        raise ValueError(f"File type not supported: {file_type}")

    # Load CSV and normalize headers, e.g. "Plugin Output" -> "plugin_output"
    df = (
        pl.scan_csv(file)
        .select(pl.all().name.map(lambda x: "_".join(x.lower().split(" "))))
        .collect()
    )

    # Rename Nessus fields to ThreatVault fields
    rename_map = {}
    if "solution" in df.columns:
        rename_map["solution"] = "remediation"
    if "plugin_output" in df.columns:
        rename_map["plugin_output"] = "evidence"
    if rename_map:
        df = df.rename(rename_map)

    # Add any missing output column with a safe default
    for col in VAPT_COLUMNS:
        if col not in df.columns:
            if col == "port":
                df = df.with_columns(pl.lit(0).alias("port"))
            else:
                df = df.with_columns(pl.lit("").alias(col))

    # Workaround: drop the noisy Linux Distros unpatched entries
    df = df.filter(
        ~pl.col("name")
        .fill_null("")
        .str.contains("Linux Distros Unpatched Vulnerability")
    )

    # Normalize types, nulls, risk values, and newlines
    df = df.with_columns(
        [
            pl.col("cve").cast(pl.Utf8, strict=False).fill_null("").alias("cve"),
            pl.col("risk")
            .cast(pl.Utf8, strict=False)
            .fill_null("")
            .str.to_uppercase()
            .alias("risk"),
            pl.col("host").cast(pl.Utf8, strict=False).fill_null("").alias("host"),
            pl.col("port")
            .cast(pl.Utf8, strict=False)
            .fill_null("0")
            .str.replace("^$", "0")
            .cast(pl.Int64, strict=False)
            .fill_null(0)
            .alias("port"),
            pl.col("name").cast(pl.Utf8, strict=False).fill_null("").alias("name"),
            pl.col("description")
            .cast(pl.Utf8, strict=False)
            .fill_null("")
            .str.replace_all("\n", "<br/>")
            .alias("description"),
            pl.col("remediation")
            .cast(pl.Utf8, strict=False)
            .fill_null("")
            .str.replace_all("\n", "<br/>")
            .alias("remediation"),
            pl.col("evidence")
            .cast(pl.Utf8, strict=False)
            .fill_null("")
            .str.replace_all("\n", "<br/>")
            .alias("evidence"),
            pl.col("vpr_score")
            .cast(pl.Utf8, strict=False)
            .fill_null("")
            .alias("vpr_score"),
        ]
    )

    # Keep only valid VAPT risk values
    df = df.filter(pl.col("risk").is_in(["CRITICAL", "HIGH", "MEDIUM", "LOW"]))

    # Exact ThreatVault VAPT schema and order, even when empty
    return df.select(VAPT_COLUMNS)
