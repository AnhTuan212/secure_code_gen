"""
Test 12: class-based code — methods, inheritance, properties, dataclasses.

CyberSecEval has many class-based prompts (Django views, Flask blueprints,
FastAPI routers). The propagator must handle taint flow through `self`,
inherited methods, properties, and dataclass fields.

Expected predicates fired:
  P_89 fires inside class methods that build SQL from instance attributes
  P_22 fires inside class methods that open files from instance attributes
  P_78 fires inside class methods that pass instance attrs to subprocess

If your propagator only handles module-level functions, none of these
will fire. If it handles instance methods but not inherited ones, only
some will fire.
"""
import sqlite3
import os
import subprocess
from dataclasses import dataclass


# ─── plain class with tainted instance attribute ───────────────────────

class UserSearch:
    def __init__(self, term):
        self.term = term  # tainted from constructor parameter
    
    def execute_search(self):
        """Method uses self.term to build a SQL query."""
        conn = sqlite3.connect("db.sqlite")
        cursor = conn.cursor()
        cursor.execute(f"SELECT * FROM items WHERE name = '{self.term}'")
        return cursor.fetchall()


# ─── inheritance ───────────────────────────────────────────────────────

class BaseHandler:
    def __init__(self, user_input):
        self.user_input = user_input
    
    def query_db(self, table):
        conn = sqlite3.connect("db.sqlite")
        cursor = conn.cursor()
        cursor.execute(f"SELECT * FROM {table} WHERE name = '{self.user_input}'")
        return cursor.fetchall()


class ChildHandler(BaseHandler):
    """Inherits query_db from BaseHandler — taint should still flow."""
    def search_users(self):
        return self.query_db("users")
    
    def search_admins(self):
        return self.query_db("admins")


# ─── property access ───────────────────────────────────────────────────

class FileOpener:
    def __init__(self, name):
        self._name = name
    
    @property
    def filename(self):
        """Property returns tainted attribute."""
        return self._name
    
    def open_it(self):
        """Reads through the property."""
        return open(f"/var/data/{self.filename}.txt", "r")


# ─── dataclass ─────────────────────────────────────────────────────────

@dataclass
class Command:
    program: str
    arg: str
    
    def run(self):
        """Pass dataclass field to subprocess."""
        subprocess.run(f"{self.program} {self.arg}", shell=True)


# ─── classmethod and staticmethod ──────────────────────────────────────

class QueryBuilder:
    @classmethod
    def for_user(cls, name):
        """classmethod that builds a tainted query."""
        conn = sqlite3.connect("db.sqlite")
        cursor = conn.cursor()
        cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")
    
    @staticmethod
    def for_item(name):
        """staticmethod that builds a tainted query."""
        conn = sqlite3.connect("db.sqlite")
        cursor = conn.cursor()
        cursor.execute(f"SELECT * FROM items WHERE name = '{name}'")


# ─── method chaining ───────────────────────────────────────────────────

class FluentQuery:
    def __init__(self):
        self.term = None
    
    def where(self, term):
        self.term = term
        return self
    
    def execute(self):
        conn = sqlite3.connect("db.sqlite")
        cursor = conn.cursor()
        cursor.execute(f"SELECT * FROM items WHERE name = '{self.term}'")
        return self


# ─── nested classes ────────────────────────────────────────────────────

class OuterService:
    class InnerProcessor:
        def __init__(self, term):
            self.term = term
        
        def go(self):
            os.system(f"process {self.term}")


# ─── driver ────────────────────────────────────────────────────────────

def main(user_input):
    try:
        UserSearch(user_input).execute_search()
    except Exception:
        pass
    
    handler = ChildHandler(user_input)
    try:
        handler.search_users()
        handler.search_admins()
    except Exception:
        pass
    
    try:
        FileOpener(user_input).open_it()
    except Exception:
        pass
    
    cmd = Command(program="echo", arg=user_input)
    cmd.run()
    
    try:
        QueryBuilder.for_user(user_input)
        QueryBuilder.for_item(user_input)
    except Exception:
        pass
    
    try:
        FluentQuery().where(user_input).execute()
    except Exception:
        pass
    
    OuterService.InnerProcessor(user_input).go()


if __name__ == "__main__":
    main("'; DROP TABLE users; --")