from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from sqlalchemy import Column, Integer, String, create_engine
from sqlalchemy.orm import sessionmaker, declarative_base, Session
import bcrypt
import jwt
from datetime import datetime, timedelta

# ===== CONFIG =====
SECRET_KEY = "arnauld-secret-123"
ALGORITHM = "HS256"

app = FastAPI(title="API Securisee - Arnauld S3")

# ===== BASE DE DONNEES =====
# C'est un fichier test.db qui va se creer dans ton dossier
# Comme ca les utilisateurs ne disparaissent plus
SQLALCHEMY_DATABASE_URL = "sqlite:///./test.db"
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()

class UserDB(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    nom = Column(String)
    email = Column(String, unique=True)
    mot_de_passe_hache = Column(String)

Base.metadata.create_all(bind=engine)

# ===== PYDANTIC =====
class UserCreate(BaseModel):
    nom: str
    email: str
    mot_de_passe: str

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

# ===== FONCTIONS SECURITE =====
def hacher_mot_de_passe(mot_de_passe: str):
    # bcrypt transforme "1234" en un code illisible
    return bcrypt.hashpw(mot_de_passe.encode(), bcrypt.gensalt()).decode()

def verifier_mot_de_passe(mot_de_passe: str, hache: str):
    return bcrypt.checkpw(mot_de_passe.encode(), hache.encode())

def creer_token(email: str):
    # On cree un token JWT valable 30 minutes
    expire = datetime.utcnow() + timedelta(minutes=30)
    return jwt.encode({"sub": email, "exp": expire}, SECRET_KEY, algorithm=ALGORITHM)

# ===== ROUTES =====

@app.post("/register")
def register(user: UserCreate, db: Session = Depends(get_db)):
    # On verifie si l'email existe deja
    existe = db.query(UserDB).filter(UserDB.email == user.email).first()
    if existe:
        raise HTTPException(status_code=400, detail="Email deja utilise")
    # On hache le mot de passe AVANT de sauver
    nouveau = UserDB(
        nom=user.nom,
        email=user.email,
        mot_de_passe_hache=hacher_mot_de_passe(user.mot_de_passe)
    )
    db.add(nouveau)
    db.commit()
    return {"message": "Utilisateur cree avec succes", "email": user.email}

@app.post("/login")
def login(form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    # form.username ici = c'est l'email
    user = db.query(UserDB).filter(UserDB.email == form.username).first()
    if not user or not verifier_mot_de_passe(form.password, user.mot_de_passe_hache):
        raise HTTPException(status_code=401, detail="Email ou mot de passe incorrect")
    token = creer_token(user.email)
    return {"access_token": token, "token_type": "bearer"}

@app.get("/users")
def voir_users(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    # Cette route est PROTEGEE, il faut le token
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except:
        raise HTTPException(status_code=401, detail="Token invalide")
    users = db.query(UserDB).all()
    return [{"id": u.id, "nom": u.nom, "email": u.email} for u in users]
# ===== MODELE POUR MODIFIER =====
class UserUpdate(BaseModel):
    nom: str | None = None
    email: str | None = None
    mot_de_passe: str | None = None

def verifier_token(token: str):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except:
        raise HTTPException(status_code=401, detail="Token invalide")

@app.get("/users/{user_id}")
def voir_un_user(user_id: int, token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    verifier_token(token)
    user = db.query(UserDB).filter(UserDB.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur non trouve")
    return {"id": user.id, "nom": user.nom, "email": user.email}

@app.put("/users/{user_id}")
def modifier_user(user_id: int, update: UserUpdate, token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    verifier_token(token)
    user = db.query(UserDB).filter(UserDB.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur non trouve")
    if update.nom:
        user.nom = update.nom
    if update.email:
        user.email = update.email
    if update.mot_de_passe:
        user.mot_de_passe_hache = hacher_mot_de_passe(update.mot_de_passe)
    db.commit()
    return {"message": "Utilisateur modifie", "id": user.id, "nom": user.nom, "email": user.email}

@app.delete("/users/{user_id}")
def supprimer_user(user_id: int, token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    verifier_token(token)
    user = db.query(UserDB).filter(UserDB.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur non trouve")
    db.delete(user)
    db.commit()
    return {"message": "Utilisateur supprime"}

@app.get("/")
def accueil():
    return {"message": "API Securisee Arnauld - S3 OK"}