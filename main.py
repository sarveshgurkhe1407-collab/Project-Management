import os
from datetime import datetime
from typing import Optional
from contextlib import asynccontextmanager

from fastapi import FastAPI, Depends, Request, Form, HTTPException, status, Query
from fastapi.responses import RedirectResponse, HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.sessions import SessionMiddleware
from fastapi.templating import Jinja2Templates

from sqlalchemy import create_engine, Column, Integer, String, Text, Date, DateTime, ForeignKey
from sqlalchemy.orm import declarative_base, sessionmaker, relationship, Session as OrmSession
from passlib.hash import pbkdf2_sha256

# -------------------------------------------------------
# SETTINGS
# -------------------------------------------------------
DATABASE_URL = "mysql+pymysql://root:Sarvesh07@localhost:3306/pms_db"
SECRET_KEY = "3b9a7aee96c64867abf4a1df0a7fdb86f1f4c2123e7f8f4c5fcb6e8c347d02f3"

engine = create_engine(DATABASE_URL, pool_pre_ping=True, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
Base = declarative_base()

# -------------------------------------------------------
# MODELS
# -------------------------------------------------------
class User(Base):
    __tablename__ = "Users"
    user_id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    email = Column(String(100), unique=True, nullable=False)
    role = Column(String(50), nullable=False)
    password = Column(String(255), nullable=False)
    progress_updates = relationship("Progress", back_populates="updated_by_user")

class Project(Base):
    __tablename__ = "Projects"
    project_id = Column(Integer, primary_key=True)
    project_name = Column(String(150), nullable=False)
    description = Column(Text)
    start_date = Column(Date)
    end_date = Column(Date)
    status = Column(String(50), default="Active")
    tasks = relationship("Task", back_populates="project", cascade="all, delete")
    team = relationship("Team", back_populates="project", cascade="all, delete")

class Task(Base):
    __tablename__ = "Tasks"
    task_id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("Projects.project_id", ondelete="CASCADE"))
    task_name = Column(String(150), nullable=False)
    description = Column(Text)
    status = Column(String(50), default="Pending")
    due_date = Column(Date)
    project = relationship("Project", back_populates="tasks")
    progress = relationship("Progress", back_populates="task", cascade="all, delete")

class Team(Base):
    __tablename__ = "Teams"
    team_id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("Projects.project_id", ondelete="CASCADE"))
    user_id = Column(Integer, ForeignKey("Users.user_id", ondelete="CASCADE"))
    role_in_project = Column(String(50), nullable=False)
    project = relationship("Project", back_populates="team")
    user = relationship("User")

class Progress(Base):
    __tablename__ = "Progress"
    progress_id = Column(Integer, primary_key=True)
    task_id = Column(Integer, ForeignKey("Tasks.task_id", ondelete="CASCADE"))
    update_date = Column(DateTime, default=datetime.utcnow)
    update_text = Column(Text)
    updated_by = Column(Integer, ForeignKey("Users.user_id", ondelete="SET NULL"))
    task = relationship("Task", back_populates="progress")
    updated_by_user = relationship("User", back_populates="progress_updates")

# -------------------------------------------------------
# APP
# -------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI):
    print("🚀 Starting Project Management System...")
    Base.metadata.create_all(engine)
    yield
    print("🛑 Shutting down Project Management System...")

app = FastAPI(title="Project Management System", lifespan=lifespan)
app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], allow_methods=["*"], allow_headers=["*"], allow_credentials=True
)
templates = Jinja2Templates(directory="templates")

# -------------------------------------------------------
# HELPERS
# -------------------------------------------------------
def get_db() -> OrmSession:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def current_user(request: Request, db: OrmSession = Depends(get_db)) -> Optional[User]:
    uid = request.session.get("uid")
    return db.get(User, uid) if uid else None

def require_login(user: User = Depends(current_user)):
    if not user:
        raise HTTPException(status_code=status.HTTP_302_FOUND, detail="Login required")
    return user

def require_role(*allowed_roles: str):
    def checker(user: User = Depends(require_login)):
        if user.role not in allowed_roles:
            raise HTTPException(status_code=403, detail=f"Role '{user.role}' not allowed")
        return user
    return checker

def visible_project_ids_for(user: User, db: OrmSession):
    """Return project IDs visible to this user (None = Manager sees all)."""
    if user.role == "Manager":
        return None
    rows = db.query(Team.project_id).filter(Team.user_id == user.user_id).distinct().all()
    return [r[0] for r in rows]

# -------------------------------------------------------
# AUTH
# -------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
def root(request: Request, user: Optional[User] = Depends(current_user)):
    if user:
        return RedirectResponse(url="/dashboard", status_code=302)
    return templates.TemplateResponse("login.html", {"request": request})

@app.post("/login")
def login(request: Request, email: str = Form(...), password: str = Form(...), db: OrmSession = Depends(get_db)):
    u = db.query(User).filter(User.email == email).first()
    if not u or not pbkdf2_sha256.verify(password, u.password):
        return templates.TemplateResponse("login.html", {"request": request, "error": "Invalid credentials"}, status_code=400)
    request.session["uid"] = u.user_id
    return RedirectResponse("/dashboard", status_code=302)

@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", status_code=302)

@app.post("/register")
def register(name: str = Form(...), email: str = Form(...), role: str = Form(...),
             password: str = Form(...), db: OrmSession = Depends(get_db)):
    if len(password.encode()) > 128:
        raise HTTPException(400, "Password too long (max 128 chars)")
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(400, "Email already registered")
    u = User(name=name, email=email, role=role, password=pbkdf2_sha256.hash(password))
    max_id = db.query(User.user_id).order_by(User.user_id.desc()).first()
    u.user_id = (max_id[0] + 1) if max_id else 101
    db.add(u); db.commit()
    return RedirectResponse("/", status_code=302)

# -------------------------------------------------------
# DASHBOARD (filtered)
# -------------------------------------------------------
@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, user: User = Depends(require_login), db: OrmSession = Depends(get_db)):
    visible_ids = visible_project_ids_for(user, db)

    if visible_ids is None:
        project_q = db.query(Project)
        task_q = db.query(Task)
        progress_q = db.query(Progress)
    else:
        project_q = db.query(Project).filter(Project.project_id.in_(visible_ids))
        task_q = db.query(Task).filter(Task.project_id.in_(visible_ids))
        progress_q = db.query(Progress).join(Task).filter(Task.project_id.in_(visible_ids))

    return templates.TemplateResponse("dashboard.html", {
        "request": request, "user": user,
        "project_count": project_q.count(),
        "task_count": task_q.count(),
        "pending": task_q.filter(Task.status != "Completed").count(),
        "completed": task_q.filter(Task.status == "Completed").count(),
        "latest_updates": progress_q.order_by(Progress.update_date.desc()).limit(5).all()
    })

# -------------------------------------------------------
# PROJECTS
# -------------------------------------------------------
@app.get("/projects", response_class=HTMLResponse)
def list_projects(request: Request, user: User = Depends(require_login), db: OrmSession = Depends(get_db)):
    visible_ids = visible_project_ids_for(user, db)
    if visible_ids is None:
        projects = db.query(Project).order_by(Project.project_id).all()
    else:
        projects = db.query(Project).filter(Project.project_id.in_(visible_ids)).order_by(Project.project_id).all()

    return templates.TemplateResponse("projects.html", {
        "request": request, "user": user, "projects": projects
    })

@app.post("/projects/create")
def create_project(user: User = Depends(require_role("Manager")), db: OrmSession = Depends(get_db),
                   project_name: str = Form(...), description: str = Form(""),
                   start_date: str = Form(None), end_date: str = Form(None), status: str = Form("Active")):
    p = Project(
        project_name=project_name, description=description,
        start_date=datetime.strptime(start_date, "%Y-%m-%d").date() if start_date else None,
        end_date=datetime.strptime(end_date, "%Y-%m-%d").date() if end_date else None,
        status=status)
    max_id = db.query(Project.project_id).order_by(Project.project_id.desc()).first()
    p.project_id = (max_id[0] + 1) if max_id else 1001
    db.add(p); db.commit()
    return RedirectResponse("/projects", status_code=302)

@app.post("/projects/{project_id}/delete")
def delete_project(project_id: int, user: User = Depends(require_role("Manager")), db: OrmSession = Depends(get_db)):
    p = db.get(Project, project_id)
    if p: db.delete(p); db.commit()
    return RedirectResponse("/projects", status_code=302)

# -------------------------------------------------------
# TASKS
# -------------------------------------------------------
@app.get("/tasks", response_class=HTMLResponse)
def list_tasks(request: Request, user: User = Depends(require_login), db: OrmSession = Depends(get_db), project_id: Optional[int] = None):
    visible_ids = visible_project_ids_for(user, db)
    q = db.query(Task)

    if visible_ids is None:
        if project_id:
            q = q.filter(Task.project_id == project_id)
    else:
        if project_id:
            if project_id in visible_ids:
                q = q.filter(Task.project_id == project_id)
            else:
                q = q.filter(False)
        else:
            q = q.filter(Task.project_id.in_(visible_ids))

    tasks = q.order_by(Task.task_id).all()
    proj_list = db.query(Project).filter(Project.project_id.in_(visible_ids)) if visible_ids else db.query(Project)
    return templates.TemplateResponse("tasks.html", {
        "request": request, "user": user, "tasks": tasks, "projects": proj_list.all()
    })

@app.post("/tasks/create")
def create_task(user: User = Depends(require_role("Manager")), db: OrmSession = Depends(get_db),
                project_id: int = Form(...), task_name: str = Form(...),
                description: str = Form(""), status: str = Form("Pending"),
                due_date: str = Form(None)):
    t = Task(
        project_id=project_id, task_name=task_name, description=description, status=status,
        due_date=datetime.strptime(due_date, "%Y-%m-%d").date() if due_date else None)
    max_id = db.query(Task.task_id).order_by(Task.task_id.desc()).first()
    t.task_id = (max_id[0] + 1) if max_id else 2001
    db.add(t); db.commit()
    return RedirectResponse("/tasks", status_code=302)

@app.post("/tasks/{task_id}/status")
def update_task_status(task_id: int, status_val: str = Form(...),
                       user: User = Depends(require_login), db: OrmSession = Depends(get_db)):
    t = db.get(Task, task_id)
    if not t:
        raise HTTPException(404, "Task not found")
    if user.role not in ["Manager", "Developer"]:
        raise HTTPException(403, "Only Managers or Developers can change task status")
    if user.role == "Developer":
        membership = db.query(Team).filter_by(project_id=t.project_id, user_id=user.user_id).first()
        if not membership:
            raise HTTPException(403, "You are not assigned to this project")
    t.status = status_val
    db.commit()
    return RedirectResponse("/tasks", status_code=302)

@app.post("/tasks/{task_id}/delete")
def delete_task(task_id: int, user: User = Depends(require_role("Manager")), db: OrmSession = Depends(get_db)):
    t = db.get(Task, task_id)
    if t: db.delete(t); db.commit()
    return RedirectResponse("/tasks", status_code=302)

# -------------------------------------------------------
# PROGRESS
# -------------------------------------------------------
@app.get("/progress", response_class=HTMLResponse)
def list_progress(request: Request, user: User = Depends(require_login), db: OrmSession = Depends(get_db)):
    visible_ids = visible_project_ids_for(user, db)

    if visible_ids is None:
        items = db.query(Progress).order_by(Progress.update_date.desc()).all()
        tasks = db.query(Task).order_by(Task.task_id).all()
    else:
        items = (
            db.query(Progress)
            .join(Task, Progress.task_id == Task.task_id)
            .filter(Task.project_id.in_(visible_ids))
            .order_by(Progress.update_date.desc())
            .all()
        )
        tasks = db.query(Task).filter(Task.project_id.in_(visible_ids)).order_by(Task.task_id).all()

    return templates.TemplateResponse("progress.html", {
        "request": request, "user": user, "items": items, "tasks": tasks
    })

@app.post("/progress/create")
def create_progress(user: User = Depends(require_login), db: OrmSession = Depends(get_db),
                    task_id: int = Form(...), update_text: str = Form(...)):
    task = db.get(Task, task_id)
    if not task:
        raise HTTPException(404, "Task not found")

    # Managers can add progress anywhere; others only on assigned projects
    if user.role != "Manager":
        membership = db.query(Team).filter_by(project_id=task.project_id, user_id=user.user_id).first()
        if not membership:
            raise HTTPException(403, "You are not assigned to this project")

    pr = Progress(task_id=task_id, update_text=update_text,
                  updated_by=user.user_id, update_date=datetime.utcnow())
    max_id = db.query(Progress.progress_id).order_by(Progress.progress_id.desc()).first()
    pr.progress_id = (max_id[0] + 1) if max_id else 3001
    db.add(pr); db.commit()
    return RedirectResponse("/progress", status_code=302)

# -------------------------------------------------------
# TEAMS & USERS
# -------------------------------------------------------
@app.get("/teams", response_class=HTMLResponse)
def list_teams(request: Request, user: User = Depends(require_login), db: OrmSession = Depends(get_db)):
    return templates.TemplateResponse("teams.html", {
        "request": request, "user": user,
        "teams": db.query(Team).all(),
        "users": db.query(User).all(),
        "projects": db.query(Project).all()
    })

@app.post("/teams/create")
def add_team(user: User = Depends(require_role("Manager")), db: OrmSession = Depends(get_db),
             project_id: int = Form(...), user_id: int = Form(...), role_in_project: str = Form(...)):
    item = Team(project_id=project_id, user_id=user_id, role_in_project=role_in_project)
    max_id = db.query(Team.team_id).order_by(Team.team_id.desc()).first()
    item.team_id = (max_id[0] + 1) if max_id else 501
    db.add(item); db.commit()
    return RedirectResponse("/teams", status_code=302)

@app.get("/users", response_class=HTMLResponse)
def list_users(request: Request, user: User = Depends(require_role("Manager")), db: OrmSession = Depends(get_db)):
    return templates.TemplateResponse("users.html", {"request": request, "user": user, "users": db.query(User).all()})
