import hashlib
import hmac
import json
import secrets
from datetime import date
from pathlib import Path
from typing import Literal

from fastapi import Cookie, Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

BASE = Path(__file__).parent
DB = BASE / "tareas.json"
DB_USUARIOS = BASE / "usuarios.json"
DB_SESIONES = BASE / "sesiones.json"

app = FastAPI(title="Control de tareas")


# ---------------------------------------------------------------- Modelos
class TareaIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    titulo: str = Field(min_length=2, max_length=80)
    materia: str = Field(min_length=2, max_length=50)
    fecha_entrega: date
    descripcion: str = Field(default="", max_length=300)


class Tarea(TareaIn):
    id: int
    usuario_id: int = 0
    estado: Literal["pendiente", "entregada"] = "pendiente"


class RegistroIn(BaseModel):
    nombre: str = Field(min_length=2, max_length=50)
    correo: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$", max_length=100)
    password: str = Field(min_length=6, max_length=100)
    rol: Literal["alumno", "maestro"] = "alumno"


class LoginIn(BaseModel):
    correo: str = Field(max_length=100)
    password: str = Field(max_length=100)
    rol: Literal["alumno", "maestro"] | None = None


# ---------------------------------------------------------------- Persistencia
def leer_json(ruta: Path, defecto):
    if not ruta.exists():
        return defecto
    try:
        return json.loads(ruta.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise RuntimeError(
            f"El archivo {ruta.name} está dañado (línea {e.lineno}, columna {e.colno}): {e.msg}. "
            "Corrígelo o bórralo para empezar de cero."
        ) from e


def escribir_json(ruta: Path, datos) -> None:
    ruta.write_text(json.dumps(datos, ensure_ascii=False, indent=2), encoding="utf-8")


def cargar() -> list[Tarea]:
    resultado = []
    for i, t in enumerate(leer_json(DB, []), start=1):
        try:
            resultado.append(Tarea(**t))
        except (ValidationError, TypeError) as e:
            raise RuntimeError(f"La tarea #{i} de {DB.name} tiene datos inválidos: {e}") from e
    return resultado


def guardar() -> None:
    escribir_json(DB, [t.model_dump(mode="json") for t in tareas])


tareas: list[Tarea] = cargar()
usuarios: list[dict] = leer_json(DB_USUARIOS, [])
sesiones: dict[str, int] = leer_json(DB_SESIONES, {})  # token -> id de usuario


# ---------------------------------------------------------------- Errores claros
CAMPOS = {
    "titulo": "título",
    "materia": "materia",
    "fecha_entrega": "fecha de entrega",
    "descripcion": "descripción",
    "nombre": "nombre",
    "correo": "correo",
    "password": "contraseña",
    "rol": "tipo de cuenta",
    "tarea_id": "id de la tarea",
}


def traducir_error(e: dict) -> str:
    loc = [str(x) for x in e.get("loc", ())]
    campo = CAMPOS.get(loc[-1], loc[-1]) if len(loc) > 1 else "datos"
    tipo = e.get("type", "")
    ctx = e.get("ctx", {})
    if tipo == "missing":
        return f"Falta el campo «{campo}»"
    if tipo == "string_too_short":
        return f"El campo «{campo}» es muy corto (mínimo {ctx.get('min_length')} caracteres)"
    if tipo == "string_too_long":
        return f"El campo «{campo}» es muy largo (máximo {ctx.get('max_length')} caracteres)"
    if tipo == "string_pattern_mismatch":
        return f"El campo «{campo}» no tiene un formato válido (ejemplo: nombre@correo.com)"
    if tipo.startswith("date"):
        return f"La «{campo}» no es una fecha válida (usa el formato AAAA-MM-DD)"
    if tipo == "literal_error":
        return f"El campo «{campo}» tiene un valor no permitido ({e.get('msg')})"
    if tipo in ("string_type", "int_parsing", "int_type"):
        return f"El campo «{campo}» tiene un tipo incorrecto: {e.get('msg')}"
    if tipo == "json_invalid":
        return "El contenido enviado no es un JSON válido"
    return f"Campo «{campo}»: {e.get('msg')}"


@app.exception_handler(RequestValidationError)
async def error_de_validacion(request: Request, exc: RequestValidationError):
    mensajes = [traducir_error(e) for e in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": ". ".join(mensajes)})


@app.exception_handler(Exception)
async def error_inesperado(request: Request, exc: Exception):
    return JSONResponse(
        status_code=500,
        content={"detail": f"Error interno del servidor ({type(exc).__name__}): {exc}"},
    )


# ---------------------------------------------------------------- Seguridad
def hashear(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), 200_000
    ).hex()


def usuario_actual(sesion: str | None = Cookie(default=None)) -> dict:
    uid = sesiones.get(sesion or "")
    for u in usuarios:
        if u["id"] == uid:
            return u
    raise HTTPException(status_code=401, detail="Inicia sesión para continuar")


def abrir_sesion(respuesta: Response, usuario: dict) -> None:
    token = secrets.token_urlsafe(32)
    sesiones[token] = usuario["id"]
    escribir_json(DB_SESIONES, sesiones)
    respuesta.set_cookie(
        "sesion", token, httponly=True, samesite="lax", max_age=60 * 60 * 24 * 7
    )


def publico(u: dict) -> dict:
    return {
        "id": u["id"],
        "nombre": u["nombre"],
        "correo": u["correo"],
        "rol": u.get("rol", "alumno"),  # cuentas viejas = alumno
    }


def maestro_actual(usuario: dict = Depends(usuario_actual)) -> dict:
    if usuario.get("rol") != "maestro":
        raise HTTPException(status_code=403, detail="Solo para maestros")
    return usuario


# ---------------------------------------------------------------- Páginas
@app.get("/")
def inicio():
    return FileResponse(BASE / "index.html")


# ---------------------------------------------------------------- Usuarios
@app.post("/api/registro", status_code=201)
def registrar_usuario(datos: RegistroIn, respuesta: Response):
    correo = datos.correo.strip().lower()
    if any(u["correo"] == correo for u in usuarios):
        raise HTTPException(status_code=409, detail="Ese correo ya está registrado")
    salt = secrets.token_hex(16)
    usuario = {
        "id": max((u["id"] for u in usuarios), default=0) + 1,
        "nombre": datos.nombre.strip(),
        "correo": correo,
        "rol": datos.rol,
        "salt": salt,
        "hash": hashear(datos.password, salt),
    }
    usuarios.append(usuario)
    escribir_json(DB_USUARIOS, usuarios)
    abrir_sesion(respuesta, usuario)
    return publico(usuario)


@app.post("/api/login")
def iniciar_sesion(datos: LoginIn, respuesta: Response):
    correo = datos.correo.strip().lower()
    u = next((u for u in usuarios if u["correo"] == correo), None)
    if u is None:
        raise HTTPException(status_code=401, detail="No existe una cuenta con ese correo")
    if not hmac.compare_digest(u["hash"], hashear(datos.password, u["salt"])):
        raise HTTPException(status_code=401, detail="La contraseña es incorrecta")
    if datos.rol and u.get("rol", "alumno") != datos.rol:
        raise HTTPException(
            status_code=403,
            detail=f"Esta cuenta no es de {datos.rol}. Elige el tipo de cuenta correcto.",
        )
    abrir_sesion(respuesta, u)
    return publico(u)


@app.post("/api/logout", status_code=204)
def cerrar_sesion(respuesta: Response, sesion: str | None = Cookie(default=None)):
    if sesion and sesiones.pop(sesion, None) is not None:
        escribir_json(DB_SESIONES, sesiones)
    respuesta.delete_cookie("sesion")


@app.get("/api/yo")
def quien_soy(usuario: dict = Depends(usuario_actual)):
    return publico(usuario)


# ---------------------------------------------------------------- Panel del maestro
@app.get("/api/maestro/alumnos")
def alumnos_con_tareas(_: dict = Depends(maestro_actual)):
    resultado = []
    for u in usuarios:
        if u.get("rol", "alumno") != "alumno":
            continue
        suyas = [t for t in tareas if t.usuario_id == u["id"]]
        resultado.append({**publico(u), "tareas": suyas})
    return resultado


# ---------------------------------------------------------------- Tareas (por usuario)
@app.get("/api/tareas")
def listar_tareas(usuario: dict = Depends(usuario_actual)):
    return [t for t in tareas if t.usuario_id == usuario["id"]]


@app.post("/api/tareas", status_code=201)
def registrar_tarea(datos: TareaIn, usuario: dict = Depends(usuario_actual)):
    nuevo_id = max((t.id for t in tareas), default=0) + 1
    tarea = Tarea(id=nuevo_id, usuario_id=usuario["id"], **datos.model_dump())
    tareas.append(tarea)
    guardar()
    return tarea


def buscar_tarea(tarea_id: int, usuario: dict) -> Tarea:
    for t in tareas:
        if t.id == tarea_id:
            if t.usuario_id != usuario["id"]:
                raise HTTPException(status_code=403, detail="Esa tarea pertenece a otro usuario")
            return t
    raise HTTPException(status_code=404, detail=f"No existe la tarea con id {tarea_id}")


@app.put("/api/tareas/{tarea_id}")
def editar_tarea(tarea_id: int, datos: TareaIn, usuario: dict = Depends(usuario_actual)):
    t = buscar_tarea(tarea_id, usuario)
    t.titulo = datos.titulo
    t.materia = datos.materia
    t.fecha_entrega = datos.fecha_entrega
    t.descripcion = datos.descripcion
    guardar()
    return t


@app.patch("/api/tareas/{tarea_id}/estado")
def cambiar_estado(tarea_id: int, usuario: dict = Depends(usuario_actual)):
    t = buscar_tarea(tarea_id, usuario)
    t.estado = "entregada" if t.estado == "pendiente" else "pendiente"
    guardar()
    return t


@app.delete("/api/tareas/{tarea_id}", status_code=204)
def eliminar_tarea(tarea_id: int, usuario: dict = Depends(usuario_actual)):
    tareas.remove(buscar_tarea(tarea_id, usuario))
    guardar()
