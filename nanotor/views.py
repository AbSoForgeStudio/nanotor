"""
NanoTor Lab - Django views.

Every tool is a server-rendered function view: HTML form in, HTML results out.
"""

import json
from collections import Counter

from django.contrib.auth import authenticate, login as auth_login, logout as auth_logout
from django.contrib.auth.models import User
from django.http import Http404, JsonResponse
from django.shortcuts import redirect, render

from core import registry
from core.helpers import data_path

from .models import log_activity


# ---------------------------------------------------------------------------
# Data loaders
# ---------------------------------------------------------------------------

def _load_json(name):
    with open(data_path(name), encoding="utf-8") as f:
        return json.load(f)


def get_glossary():
    return _load_json("glossary.json")["terms"]


def get_lessons():
    return _load_json("lessons.json")["modules"]


def get_ctf():
    return _load_json("ctf.json")["challenges"]


def get_ctf_ids():
    return [c["id"] for c in get_ctf()]


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------

def index(request):
    tools_by_cat = Counter(t["category"] for t in registry.TOOLS)
    category_list = [
        {"id": cid, **cat, "count": tools_by_cat.get(cid, 0)}
        for cid, cat in registry.CATEGORIES.items()
    ]
    return render(request, "index.html", {
        "active": "dashboard",
        "category_list": category_list,
        "featured_tools": [registry.get_tool(i) for i in
                           ("live-location-trace", "password-generator", "port-scanner",
                            "hash-cracker", "web-scanner", "metadata-extractor")],
        "module_count": len(get_lessons()),
        "challenge_count": len(get_ctf()),
    })


def tools_page(request):
    tools = [registry.tool_meta(t) for t in registry.TOOLS]
    tools_by_category = {
        cid: [t for t in tools if t["category"] == cid]
        for cid in registry.CATEGORIES
    }
    return render(request, "tools.html", {
        "active": "tools",
        "tools": tools,
        "tools_by_category": tools_by_category,
    })


def tool_page(request, tool_id):
    t = registry.get_tool(tool_id)
    if not t:
        raise Http404("Unknown tool.")
    result = None
    if request.method == "POST":
        params = {k: v for k, v in request.POST.items() if v not in (None, "")}
        try:
            if t.get("has_file"):
                result = t["handler"](params, request.FILES)
            else:
                result = t["handler"](params)
        except Exception as exc:  # defensive
            result = {"error": f"Tool error: {exc}"}
    return render(request, "tool.html", {
        "active": "tools",
        "tool": registry.tool_meta(t),
        "result": result,
    })


def learn_page(request):
    return render(request, "learn.html", {"active": "learn", "modules": get_lessons()})


def module_page(request, module_id):
    mod = next((m for m in get_lessons() if m["id"] == module_id), None)
    if not mod:
        raise Http404("Unknown module.")
    return render(request, "module.html", {"active": "learn", "module": mod,
                                           "modules": get_lessons()})


def lesson_page(request, module_id, lesson_id):
    modules = get_lessons()
    mod = next((m for m in modules if m["id"] == module_id), None)
    if not mod:
        raise Http404("Unknown module.")
    lesson = next((l for l in mod["lessons"] if l["id"] == lesson_id), None)
    if not lesson:
        raise Http404("Unknown lesson.")
    idx = next(i for i, l in enumerate(mod["lessons"]) if l["id"] == lesson_id)
    prev = mod["lessons"][idx - 1] if idx > 0 else None
    nxt = mod["lessons"][idx + 1] if idx < len(mod["lessons"]) - 1 else None
    return render(request, "lesson.html", {
        "active": "learn", "module": mod, "lesson": lesson,
        "modules": modules, "prev": prev, "next": nxt,
    })


def glossary_page(request):
    return render(request, "glossary.html", {"active": "glossary", "terms": get_glossary()})


def ctf_page(request):
    return render(request, "ctf.html", {"active": "ctf", "challenges": get_ctf()})


def ctf_hidden_source(request):
    # Simulated target page for the 'Hidden Source' challenge.
    return render(request, "ctf_lab.html")


def about_page(request):
    return render(request, "about.html", {"active": "about"})


def terms_page(request):
    return render(request, "terms.html", {"active": "about"})


def privacy_page(request):
    return render(request, "privacy.html", {"active": "about"})


# ---------------------------------------------------------------------------
# Error handlers
# ---------------------------------------------------------------------------

def handler404(request, exception):
    return render(request, "404.html", status=404)


def handler403(request, exception):
    return render(request, "403.html", status=403)


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------

def login_view(request):
    if request.method == "POST":
        username = (request.POST.get("username") or "").strip()
        password = request.POST.get("password") or ""
        user = authenticate(request, username=username, password=password)
        if user is not None:
            auth_login(request, user)
            log_activity(request, user.username, "login", "successful login")
            nxt = request.GET.get("next")
            if nxt and nxt.startswith("/") and not nxt.startswith("//"):
                return redirect(nxt)
            return redirect("index")
        log_activity(request, username or "unknown", "login_failed", "failed login attempt")
        return render(request, "login.html", {"error": "Invalid username or password."})
    return render(request, "login.html")


def register_view(request):
    error = None
    if request.method == "POST":
        username = (request.POST.get("username") or "").strip()
        password = request.POST.get("password") or ""
        confirm = request.POST.get("confirm") or ""

        if not username or not password:
            error = "Username and password are required."
        elif len(username) < 3 or len(username) > 24:
            error = "Username must be 3-24 characters."
        elif not username.replace("_", "").replace("-", "").isalnum():
            error = "Username may only contain letters, numbers, _ and -."
        elif len(password) < 6:
            error = "Password must be at least 6 characters."
        elif password != confirm:
            error = "Passwords do not match."
        elif User.objects.filter(username__iexact=username).exists():
            error = "That username is already taken."
        else:
            user = User.objects.create_user(username=username, password=password)
            log_activity(request, username, "register", "new account created")
            auth_login(request, user)
            return redirect("index")
    return render(request, "register.html", {"error": error})


def logout_view(request):
    if request.user.is_authenticated:
        log_activity(request, request.user.username, "logout", "logged out")
    auth_logout(request)
    return redirect("index")


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------

def api_ctf_verify(request):
    if request.method != "POST":
        return JsonResponse({"ok": False, "error": "Method not allowed."}, status=405)
    try:
        data = json.loads(request.body or b"{}")
    except json.JSONDecodeError:
        data = {}
    challenge_id = (data.get("challenge_id") or "").strip()
    submitted = (data.get("flag") or "").strip()

    challenge = next((c for c in get_ctf() if c["id"] == challenge_id), None)
    if not challenge:
        return JsonResponse({"ok": False, "error": "Unknown challenge."}, status=404)
    if not submitted:
        return JsonResponse({"ok": False, "error": "Enter a flag to submit."})

    correct = submitted.strip().lower() == challenge["flag"].strip().lower()
    return JsonResponse({
        "ok": True,
        "correct": correct,
        "points": challenge["points"] if correct else 0,
    })


def api_stats(request):
    return JsonResponse({
        "app": "NanoTor Lab",
        "version": "2.0.0",
        "tools": len(registry.TOOLS),
        "modules": len(get_lessons()),
        "challenges": len(get_ctf()),
        "status": "online",
    })
