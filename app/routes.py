from flask import Blueprint, render_template

main_bp = Blueprint("main", __name__)


@main_bp.route("/")
def index():
    """Dashboard / homepage."""
    return render_template("index.html")


@main_bp.route("/scan")
def scan_page():
    """Page where user enters a URL to scan."""
    return render_template("scan.html")


@main_bp.route("/results")
def results_page():
    """Page that shows scan results (loaded via JS)."""
    return render_template("results.html")


@main_bp.route("/knowledge")
def knowledge_base():
    """Educational knowledge base about vulnerabilities."""
    return render_template("knowledge.html")


@main_bp.route("/knowledge/fingerprinting")
def knowledge_fingerprinting():
    """Deep-dive page for fingerprinting."""
    return render_template("knowledge_fingerprinting.html")


@main_bp.route("/knowledge/broken-access-control")
def knowledge_bac():
    """Deep-dive page for Broken Access Control."""
    return render_template("knowledge_bac.html")


@main_bp.route("/knowledge/broken-authentication")
def knowledge_auth():
    """Deep-dive page for Broken Authentication."""
    return render_template("knowledge_auth.html")


@main_bp.route("/logs")
def logs_page():
    """Live scan log viewer."""
    return render_template("logs.html")
