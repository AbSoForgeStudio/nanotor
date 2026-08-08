from django.db import models


class ActivityLog(models.Model):
    """Audit trail for logins, registrations and admin actions."""

    ACTION_LOGIN = "login"
    ACTION_LOGIN_FAILED = "login_failed"
    ACTION_REGISTER = "register"
    ACTION_LOGOUT = "logout"
    ACTION_ADMIN = "admin_action"

    username = models.CharField(max_length=150)
    action = models.CharField(max_length=32)
    detail = models.TextField(blank=True, default="")
    ip = models.GenericIPAddressField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.username} / {self.action} / {self.created_at:%Y-%m-%d %H:%M}"


def log_activity(request, username, action, detail=""):
    """Helper to write an activity entry (IP auto-detected)."""
    ActivityLog.objects.create(
        username=username,
        action=action,
        detail=detail,
        ip=_client_ip(request),
    )


def _client_ip(request):
    try:
        return request.META.get("REMOTE_ADDR") or None
    except Exception:
        return None
