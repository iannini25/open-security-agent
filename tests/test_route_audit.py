"""Route-table extraction and neighbour-difference access-control auditing."""
import tempfile
import unittest
from pathlib import Path

from open_security_agent import route_audit


def audit(files):
    with tempfile.TemporaryDirectory() as temp:
        for rel, body in files.items():
            path = Path(temp) / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
        return route_audit.audit_routes(temp)


def signals(report):
    return {(f["method"], f["path"], f["severity"]) for f in report["findings"]}


class RouteTableTest(unittest.TestCase):
    def test_python_frameworks_are_read_with_ast(self):
        report = audit({"api.py": (
            "from fastapi import FastAPI, Depends\n"
            "from .auth import current_user\n"
            "app = FastAPI()\n"
            "@app.get('/items/{item_id}')\n"
            "def read(item_id: int, user=Depends(current_user)): ...\n"
            "@app.put('/items/{item_id}')\n"
            "def update(item_id: int): ...\n"
            "@app.route('/legacy', methods=['DELETE'])\n"
            "def legacy(): ...\n"
        )})
        self.assertEqual(report["by_framework"].get("python"), 3)
        # The guarded GET makes the unguarded PUT on the same resource a high-confidence finding.
        self.assertIn(("PUT", "/items/{item_id}", "high"), signals(report))
        # @app.route with an explicit method is recognised, not dropped.
        self.assertTrue(any(r["method"] == "DELETE" and r["path"] == "/legacy" for r in report["routes"]))

    def test_flask_blueprint_decorator_guard(self):
        report = audit({"bp.py": (
            "from flask import Blueprint\n"
            "from .auth import login_required\n"
            "bp = Blueprint('api', __name__)\n"
            "@bp.route('/orders/<int:oid>', methods=['GET'])\n"
            "@login_required\n"
            "def get_order(oid): ...\n"
            "@bp.route('/orders/<int:oid>', methods=['DELETE'])\n"
            "def delete_order(oid): ...\n"
        )})
        self.assertIn(("DELETE", "/orders/<int:oid>", "high"), signals(report))


class ExpressTest(unittest.TestCase):
    def test_middleware_guard_and_neighbour_gap(self):
        report = audit({"routes.js": (
            "const app = require('express')();\n"
            "const security = require('./security');\n"
            "app.get('/api/users/:id', security.isAuthorized(), getUser);\n"
            "app.put('/api/users/:id', updateUser);\n"
        )})
        self.assertIn(("PUT", "/api/users/:id", "high"), signals(report))

    def test_blanket_app_use_downgrades_to_low(self):
        report = audit({"routes.js": (
            "const app = require('express')();\n"
            "app.use(requireAuth);\n"
            "app.get('/api/users/:id', getUser);\n"
            "app.delete('/api/users/:id', deleteUser);\n"
        )})
        severities = {f["severity"] for f in report["findings"] if f["path"] == "/api/users/:id"}
        self.assertTrue(severities <= {"low"}, report["findings"])


class PrecisionTest(unittest.TestCase):
    def test_public_endpoints_are_not_flagged(self):
        report = audit({"routes.js": (
            "const app = require('express')();\n"
            "const security = require('./security');\n"
            "app.get('/api/users/:id', security.isAuthorized(), getUser);\n"
            "app.post('/api/users/login', doLogin);\n"
            "app.post('/api/users/register', doRegister);\n"
        )})
        flagged = {f["path"] for f in report["findings"]}
        self.assertNotIn("/api/users/login", flagged)
        self.assertNotIn("/api/users/register", flagged)
        self.assertGreaterEqual(report["public_by_convention_skipped"], 2)

    def test_no_sibling_guard_means_no_finding(self):
        report = audit({"routes.py": (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n"
            "@app.get('/a/{id}')\n"
            "def a(id: int): ...\n"
            "@app.post('/b')\n"
            "def b(): ...\n"
        )})
        self.assertEqual(report["findings"], [])

    def test_nest_class_guard_covers_methods(self):
        report = audit({"cats.controller.ts": (
            "@Controller('cats')\n"
            "@UseGuards(AuthGuard)\n"
            "export class CatsController {\n"
            "  @Get(':id') findOne() {}\n"
            "  @Delete(':id') remove() {}\n"
            "}\n"
        )})
        self.assertEqual([f for f in report["findings"] if f["framework"] == "nestjs"], [])


class GoRouterTest(unittest.TestCase):
    def test_net_http_method_patterns_and_object_paths(self):
        report = audit({"main.go": (
            "package main\n"
            "import \"net/http\"\n"
            "func routes() {\n"
            "    mux := http.NewServeMux()\n"
            "    mux.HandleFunc(\"GET /items/{id}\", getItem)\n"
            "    mux.HandleFunc(\"DELETE /items/{id}\", deleteItem)\n"
            "    mux.HandleFunc(\"/healthz\", health)\n"
            "}\n"
        )})
        rows = {(r["method"], r["path"], r["object_scoped"]) for r in report["routes"]}
        self.assertIn(("GET", "/items/{id}", True), rows)
        self.assertIn(("DELETE", "/items/{id}", True), rows)
        self.assertEqual(report["by_framework"], {"go-net-http": 3})
        self.assertEqual(report["findings"], [])  # no sibling sets an expectation on /items

    def test_chi_route_block_middleware_covers_its_routes(self):
        report = audit({"main.go": (
            "package main\n"
            "import \"github.com/go-chi/chi/v5\"\n"
            "func routes() {\n"
            "    r := chi.NewRouter()\n"
            "    r.Route(\"/orders\", func(r chi.Router) {\n"
            "        r.Use(authenticate)\n"
            "        r.Get(\"/{orderId}\", getOrder)\n"
            "    })\n"
            "    r.Delete(\"/orders/{orderId}\", deleteOrder)\n"
            "    r.Get(\"/orders/latest\", latestOrder)\n"
            "}\n"
        )})
        guarded = {(r["method"], r["path"]): r["guards"] for r in report["routes"]}
        self.assertEqual(guarded[("GET", "/orders/{orderId}")], ["authenticate"])
        self.assertEqual(report["by_framework"], {"go-chi": 3})
        # The DELETE outside the group keeps no guard, while its /orders sibling inside the group is guarded.
        # Go handler bodies are not read, so absence of an identity check is unproven: medium, needs validation.
        self.assertIn(("DELETE", "/orders/{orderId}", "medium"), signals(report))
        self.assertNotIn(("GET", "/orders/latest", "high"), signals(report))

    def test_gin_and_echo_group_middleware(self):
        report = audit({"routes.go": (
            "package main\n"
            "import (\n"
            "    \"github.com/gin-gonic/gin\"\n"
            "    \"github.com/labstack/echo/v4\"\n"
            ")\n"
            "func routes() {\n"
            "    g := gin.Default()\n"
            "    admin := g.Group(\"/admin\", authRequired)\n"
            "    admin.GET(\"/users/:id\", showUser)\n"
            "    g.DELETE(\"/admin/users/:id\", deleteUser)\n"
            "    e := echo.New()\n"
            "    secure := e.Group(\"/reports\", requireToken)\n"
            "    secure.POST(\"/:reportId\", publishReport)\n"
            "    e.GET(\"/login\", loginPage)\n"
            "}\n"
        )})
        rows = {(r["framework"], r["method"], r["path"]): r["guards"] for r in report["routes"]}
        self.assertEqual(rows[("go-gin", "GET", "/admin/users/:id")], ["authRequired"])
        self.assertEqual(rows[("go-echo", "POST", "/reports/:reportId")], ["requireToken"])
        self.assertEqual(rows[("go-echo", "GET", "/login")], [])
        self.assertIn(("DELETE", "/admin/users/:id", "medium"), signals(report))
        self.assertEqual(report["by_framework"], {"go-echo": 2, "go-gin": 2})

    def test_go_files_without_a_router_add_nothing(self):
        report = audit({"worker.go": "package main\nfunc main() { run() }\n",
                        "go.mod": "module example.com/x\n\ngo 1.22\n"})
        self.assertEqual((report["route_count"], report["findings"]), (0, []))


class SpringControllerTest(unittest.TestCase):
    def test_spring_controller_routes_guards_and_object_path(self):
        report = audit({"src/main/java/com/acme/orders/OrderController.java": (
            "package com.acme.orders;\n"
            "import org.springframework.web.bind.annotation.*;\n"
            "@RestController\n"
            "@RequestMapping(\"/orders\")\n"
            "public class OrderController {\n"
            "    @PreAuthorize(\"hasRole('USER')\")\n"
            "    @GetMapping(\"/{orderId}\")\n"
            "    public Order get(@PathVariable Long orderId) { return null; }\n"
            "    // @DeleteMapping(\"/commented\") is not a route\n"
            "    @DeleteMapping(\"/{orderId}\")\n"
            "    public void delete(@PathVariable Long orderId) { }\n"
            "}\n"
        )})
        self.assertEqual(report["by_framework"].get("spring"), 2)
        routes = {(r["method"], r["path"]): r for r in report["routes"]}
        self.assertEqual(routes[("GET", "/orders/{orderId}")]["guards"], ["PreAuthorize"])
        self.assertEqual(routes[("DELETE", "/orders/{orderId}")]["guards"], [])
        self.assertTrue(routes[("DELETE", "/orders/{orderId}")]["object_scoped"])
        self.assertIn(("DELETE", "/orders/{orderId}", "medium"), signals(report))

    def test_class_guard_applies_unless_method_declares_its_own(self):
        report = audit({"ReportController.java": (
            "@Controller\n"
            "@RequestMapping(value = \"/reports\", produces = \"application/json\")\n"
            "@Secured(\"ROLE_ADMIN\")\n"
            "public class ReportController {\n"
            "    @RequestMapping(method = RequestMethod.POST, value = \"/{id}\")\n"
            "    public void update(@PathVariable Long id) { }\n"
            "    @GetMapping(\"/health\")\n"
            "    @PermitAll\n"
            "    public String health() { return \"ok\"; }\n"
            "}\n"
        )})
        routes = {(r["method"], r["path"]): r for r in report["routes"]}
        self.assertEqual(routes[("POST", "/reports/{id}")]["guards"], ["Secured"])
        self.assertTrue(routes[("GET", "/reports/health")]["public_marked"])
        self.assertEqual(routes[("GET", "/reports/health")]["guards"], [])
        self.assertEqual(report["finding_count"], 0)


class ScanBudgetTest(unittest.TestCase):
    def test_java_files_do_not_consume_the_python_js_budget(self):
        files = {"AOne.java": "@RestController\n@RequestMapping(\"/a\")\nclass A {}\n",
                 "ATwo.java": "@RestController\n@RequestMapping(\"/b\")\nclass B {}\n",
                 "zz/api.py": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/items')\ndef read(): ...\n"}
        with tempfile.TemporaryDirectory() as temp:
            for rel, body in files.items():
                path = Path(temp) / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(body, encoding="utf-8")
            report = route_audit.audit_routes(temp, max_files=2)
        self.assertEqual(report["by_framework"].get("python"), 1)
        self.assertEqual(report["files_skipped"].get("limit-reached"), None)


class RobustnessTest(unittest.TestCase):
    def test_syntax_error_is_counted_not_raised(self):
        report = audit({"broken.py": "def (:\n", "ok.js": "const app=require('express')()\napp.get('/x/:id',h)\n"})
        self.assertEqual(report["files_skipped"].get("syntax-error"), 1)

    def test_scope_must_be_a_real_directory(self):
        with self.assertRaises(ValueError):
            route_audit.audit_routes(Path(__file__))


if __name__ == "__main__":
    unittest.main()
