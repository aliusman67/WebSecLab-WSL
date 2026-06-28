import os
import secrets

from flask import Flask, render_template


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        MAX_CONTENT_LENGTH=16 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )

    if test_config:
        app.config.update(test_config)

    from .routes import bp

    app.register_blueprint(bp)

    @app.errorhandler(403)
    def forbidden(_error):
        return render_template(
            "error.html",
            code=403,
            title="Access denied",
            message="You do not have permission to enter this area.",
            icon="shield-x",
        ), 403

    @app.errorhandler(404)
    def not_found(_error):
        return render_template(
            "error.html",
            code=404,
            title="Route not found",
            message="The endpoint may have moved, or it never existed in this lab.",
            icon="radar",
        ), 404

    @app.errorhandler(500)
    def server_error(_error):
        return render_template(
            "error.html",
            code=500,
            title="Something went sideways",
            message="The lab hit an unexpected condition. No sensitive details were exposed.",
            icon="triangle-alert",
        ), 500

    return app
