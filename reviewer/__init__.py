"""Chapter 0 (course setup; Chapter 7, Topic 62): the review agent package.

All model access goes through reviewer.llm. Importing the package installs
the redacting log filter, so no log record from any library carries a
detected name, ID or secret.
"""

from reviewer.redact_logging import install_log_filter

# Runs once, the first time anything imports `reviewer` or one of its modules.
install_log_filter()
