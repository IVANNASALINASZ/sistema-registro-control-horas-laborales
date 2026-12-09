
require('dotenv').config();

const express = require('express');
const mysql = require('mysql2');
const bcrypt = require('bcrypt');
const session = require('express-session');
const path = require('path');
const ExcelJS = require('exceljs');
const multer = require('multer');


const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        sameSite: 'lax',
        maxAge: 1000 * 60 * 60
    }
}));


// CONEXION MYSQL
const connection = mysql.createPool({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME,
    waitForConnections: true,
    connectionLimit: 10,
    allowPublicKeyRetrieval: true,
    dateStrings: true
});

const db = connection.promise();
// CONFIGURACION PARA SUBIR ARCHIVOS
const almacenamiento = multer.diskStorage({

    destination: function (req, file, cb) {
        cb(null, path.join(__dirname, 'archivos'));
    },

    filename: function (req, file, cb) {
        const nombreSeguro = Date.now() + '-' +
            file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_');

        cb(null, nombreSeguro);
    }

});

// PERMITIR SOLAMENTE PDF Y EXCEL
const subirArchivo = multer({

    storage: almacenamiento,

    limits: {
        fileSize: 10 * 1024 * 1024
    },

    fileFilter: function (req, file, cb) {

        const extensionesPermitidas =
            /\.(pdf|xlsx|xls)$/i.test(file.originalname);

        if (extensionesPermitidas) {
            cb(null, true);
        } else {
            cb(new Error('Solo se permiten archivos PDF y Excel.'));
        }
    }

});

// COMPROBAR CONEXION
db.getConnection()
    .then(conn => {
        console.log('Conexión exitosa a MySQL');
        conn.release();
    })
    .catch(error => {
        console.error('Error MySQL:', error.message);
    });

// VERIFICAR SESION
function verificarSesion(req, res, next) {
    if (!req.session.usuario) {
        return res.status(401).json({
            mensaje: 'Debes iniciar sesión.'
        });
    }

    next();
}

// VERIFICAR ROL
function verificarRol(rol) {
    return (req, res, next) => {
        if (!req.session.usuario ||
            req.session.usuario.rol !== rol) {
            return res.status(403).send('No tienes permiso para acceder.');
        }

        next();
    };
}

// PAGINA DE LOGIN
app.get('/login', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

// INICIAR SESION
app.post('/api/login', async (req, res) => {
    try {
        const { usuario, contrasena } = req.body;

        if (!usuario || !contrasena) {
            return res.status(400).json({
                mensaje: 'Completa todos los campos.'
            });
        }

        const [resultados] = await db.execute(
            `SELECT u.id_usuario, u.usuario, u.contrasena,
                    u.rol, e.id_empleado, e.nombre, e.apellido
             FROM usuarios u
             INNER JOIN empleados e
             ON u.id_empleado = e.id_empleado
             WHERE u.usuario = ? AND e.activo = TRUE`,
            [usuario]
        );
        if (resultados.length === 0) {

            const [usuarioExiste] = await db.execute(
                `SELECT id_usuario, id_empleado
                FROM usuarios
                WHERE usuario = ?`,
                [usuario]
            );

            if (usuarioExiste.length === 0) {
                return res.status(401).json({
                    mensaje: 'El usuario no existe. Verifica el nombre de usuario.'
                });
            }

            const [empleadoActivo] = await db.execute(
                `SELECT activo
                FROM empleados
                WHERE id_empleado = ?`,
                [usuarioExiste[0].id_empleado]
            );

            if (empleadoActivo.length === 0 || !empleadoActivo[0].activo) {
                return res.status(403).json({
                    mensaje: 'Esta cuenta está desactivada. Contacta al administrador.'
                });
            }
        }
        

        const cuenta = resultados[0];

        const coincide = await bcrypt.compare(
            contrasena,
            cuenta.contrasena
        );
        if (!coincide) {
            return res.status(401).json({
                mensaje: 'La contraseña es incorrecta.'
            });
        }
        

        req.session.usuario = {
            id_usuario: cuenta.id_usuario,
            id_empleado: cuenta.id_empleado,
            nombre: cuenta.nombre,
            apellido: cuenta.apellido,
            rol: cuenta.rol
        };

        const destino = cuenta.rol === 'admin'
            ? '/administrador.html'
            : '/empleado.html';

        res.json({
            mensaje: 'Inicio de sesión correcto.',
            destino
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            mensaje: 'Error al iniciar sesión.'
        });
    }
});

// INFORMACION DEL USUARIO ACTUAL
app.get('/api/usuario', verificarSesion, (req, res) => {
    res.json(req.session.usuario);
});

// CERRAR SESION
app.post('/api/logout', verificarSesion, (req, res) => {
    req.session.destroy(error => {
        if (error) {
            return res.status(500).json({
                mensaje: 'No se pudo cerrar la sesión.'
            });
        }

        res.clearCookie('connect.sid');

        res.json({
            mensaje: 'Sesión cerrada.'
        });
    });
});

// PROTEGER PANEL ADMINISTRADOR
app.get('/administrador.html',
    verificarRol('admin'),
    (req, res) => {
        res.sendFile(path.join(__dirname, 'public', 'administrador.html'));
    }
);
app.get('/solicitudes-admin.html', verificarRol('admin'), (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'solicitudes-admin.html'));
});

// PROTEGER PANEL EMPLEADO
app.get('/empleado.html',
    verificarRol('empleado'),
    (req, res) => {
        res.sendFile(path.join(__dirname, 'public', 'empleado.html'));
    }
);

const verificarAdmin = verificarRol('admin');

// REGISTRAR EMPLEADO Y CREAR SU CUENTA
app.post('/api/empleados', verificarAdmin, async (req, res) => {

    const {
        nombre,
        apellido,
        telefono,
        correo,
        usuario,
        contrasena
    } = req.body;

    if (!nombre?.trim() || !apellido?.trim() ||
        !usuario?.trim() || !contrasena ||
        contrasena.length < 8) {

        return res.status(400).json({
            mensaje: 'Completa los campos obligatorios. La contraseña debe tener al menos 8 caracteres.'
        });
    }

    let conexion;

    try {
        conexion = await connection.promise().getConnection();

        const hash = await bcrypt.hash(contrasena, 12);

        await conexion.beginTransaction();

        const [empleado] = await conexion.execute(
            `INSERT INTO empleados
            (nombre, apellido, telefono, correo)
            VALUES (?, ?, ?, ?)`,
            [
                nombre.trim(),
                apellido.trim(),
                telefono || null,
                correo?.trim() || null
            ]
        );

        await conexion.execute(
            `INSERT INTO usuarios
            (id_empleado, usuario, contrasena, rol)
            VALUES (?, ?, ?, 'empleado')`,
            [empleado.insertId, usuario.trim(), hash]
        );

        await conexion.commit();

        res.status(201).json({
            mensaje: 'Empleado registrado correctamente.'
        });

    } catch (error) {

        if (conexion) await conexion.rollback();

        console.error(error);

        res.status(400).json({
            mensaje: error.code === 'ER_DUP_ENTRY'
                ? 'El usuario o correo ya está registrado.'
                : 'No se pudo registrar el empleado.'
        });

    } finally {
        if (conexion) conexion.release();
    }
});

// CONSULTAR EMPLEADOS
app.get('/api/empleados', verificarAdmin, async (req, res) => {

    try {
        const [empleados] = await db.execute(
            `SELECT e.id_empleado, e.nombre, e.apellido,
                    e.telefono, e.correo, e.activo, u.usuario
             FROM empleados e
             INNER JOIN usuarios u
             ON e.id_empleado = u.id_empleado
             WHERE u.rol = 'empleado'
             ORDER BY e.id_empleado DESC`
        );

        res.json(empleados);

    } catch (error) {
        console.error(error);

        res.status(500).json({
            mensaje: 'Error al consultar empleados.'
        });
    }
});

 // CONSULTAR FICHA DE UN EMPLEADO
app.get('/api/empleados/:id', verificarAdmin, async (req, res) => {

    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id <= 0) {
        return res.status(400).json({
            mensaje: 'Identificador de empleado no válido.'
        });
    }

    try {

        const [empleados] = await db.execute(
            `SELECT
                e.id_empleado,
                e.nombre,
                e.apellido,
                e.telefono,
                e.correo,
                e.activo,
                u.usuario
             FROM empleados e
             INNER JOIN usuarios u
             ON e.id_empleado = u.id_empleado
             WHERE e.id_empleado = ?
             AND u.rol = 'empleado'`,
            [id]
        );

        if (empleados.length === 0) {
            return res.status(404).json({
                mensaje: 'No se encontró el empleado.'
            });
        }

        res.json(empleados[0]);

    } catch (error) {

        console.error('Error al consultar ficha:', error);

        res.status(500).json({
            mensaje: 'Error al consultar la ficha del empleado.'
        });
    }
});

// EDITAR DATOS DE UN EMPLEADO
app.put('/api/empleados/:id', verificarRol('admin'), async (req, res) => {

    const { nombre, apellido, telefono, correo } = req.body;
    const id = req.params.id;

    if (!nombre || !apellido) {
        return res.status(400).json({
            mensaje: 'El nombre y apellido son obligatorios.'
        });
    }

    try {

        const [resultado] = await db.query(
            `UPDATE empleados
             SET nombre = ?, apellido = ?, telefono = ?, correo = ?
             WHERE id_empleado = ?`,
            [nombre.trim(), apellido.trim(), telefono || null, correo || null, id]
        );

        if (resultado.affectedRows === 0) {
            return res.status(404).json({
                mensaje: 'No se encontró el empleado.'
            });
        }

        res.json({
            mensaje: 'Empleado actualizado correctamente.'
        });

    } catch (error) {

        console.error(error);

        res.status(500).json({
            mensaje: 'Error al actualizar el empleado.'
        });
    }
});
// ACTIVAR O DESACTIVAR EMPLEADO
app.put('/api/empleados/:id/estado', verificarRol('admin'), async (req, res) => {

    const id = req.params.id;

    try {

        const [empleados] = await db.query(
            'SELECT activo FROM empleados WHERE id_empleado = ?',
            [id]
        );

        if (empleados.length === 0) {
            return res.status(404).json({
                mensaje: 'No se encontró el empleado.'
            });
        }

        const nuevoEstado = empleados[0].activo ? 0 : 1;

        await db.query(
            'UPDATE empleados SET activo = ? WHERE id_empleado = ?',
            [nuevoEstado, id]
        );

        res.json({
            mensaje: nuevoEstado
                ? 'Empleado activado correctamente.'
                : 'Empleado desactivado correctamente.'
        });

    } catch (error) {

        console.error(error);

        res.status(500).json({
            mensaje: 'Error al cambiar el estado del empleado.'
        });
    }
});

// =====================================
// REGISTRO DE ASISTENCIA DEL EMPLEADO
// =====================================

// REGISTRAR ENTRADA
app.post('/api/jornadas/entrada', verificarRol('empleado'), async (req, res) => {
    try {
        const id = req.session.usuario.id_empleado;

        await db.execute(
            `INSERT INTO jornadas
            (id_empleado, fecha, hora_entrada, estado)
            VALUES (?, CURDATE(), NOW(), 'pendiente')`,
            [id]
        );

        res.json({
            mensaje: 'Entrada registrada correctamente.'
        });

    } catch (error) {
        console.error(error);

        res.status(400).json({
            mensaje: error.code === 'ER_DUP_ENTRY'
                ? 'Ya tienes una jornada registrada hoy.'
                : 'No se pudo registrar la entrada.'
        });
    }
});

// INICIAR DESCANSO
app.post('/api/jornadas/inicio-descanso', verificarRol('empleado'), async (req, res) => {
    try {
        const id = req.session.usuario.id_empleado;

        const [resultado] = await db.execute(
            `UPDATE jornadas
             SET hora_inicio_descanso = NOW()
             WHERE id_empleado = ?
             AND fecha = CURDATE()
             AND hora_entrada IS NOT NULL
             AND hora_salida IS NULL
             AND hora_inicio_descanso IS NULL
             AND hora_fin_descanso IS NULL`,
            [id]
        );

        if (resultado.affectedRows === 0) {
            return res.status(400).json({
                mensaje: 'No puedes iniciar el descanso. Verifica tu jornada.'
            });
        }

        res.json({
            mensaje: 'Inicio de descanso registrado.'
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            mensaje: 'Error al registrar el descanso.'
        });
    }
});

// TERMINAR DESCANSO
app.post('/api/jornadas/fin-descanso', verificarRol('empleado'), async (req, res) => {
    try {
        const id = req.session.usuario.id_empleado;

        const [resultado] = await db.execute(
            `UPDATE jornadas
             SET hora_fin_descanso = NOW()
             WHERE id_empleado = ?
             AND fecha = CURDATE()
             AND hora_inicio_descanso IS NOT NULL
             AND hora_fin_descanso IS NULL
             AND hora_salida IS NULL`,
            [id]
        );

        if (resultado.affectedRows === 0) {
            return res.status(400).json({
                mensaje: 'No puedes terminar el descanso. Verifica tu registro.'
            });
        }

        res.json({
            mensaje: 'Fin de descanso registrado.'
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            mensaje: 'Error al terminar el descanso.'
        });
    }
});

// REGISTRAR SALIDA
app.post('/api/jornadas/salida', verificarRol('empleado'), async (req, res) => {
    try {
        const id = req.session.usuario.id_empleado;

        const [resultado] = await db.execute(
            `UPDATE jornadas
             SET hora_salida = NOW(),
                 estado = 'completa'
             WHERE id_empleado = ?
             AND fecha = CURDATE()
             AND hora_entrada IS NOT NULL
             AND hora_salida IS NULL
             AND (
                 (hora_inicio_descanso IS NULL AND hora_fin_descanso IS NULL)
                 OR
                 (hora_inicio_descanso IS NOT NULL AND hora_fin_descanso IS NOT NULL)
             )`,
            [id]
        );

        if (resultado.affectedRows === 0) {
            return res.status(400).json({
                mensaje: 'No puedes registrar la salida. Verifica tu entrada y descanso.'
            });
        }

        res.json({
            mensaje: 'Salida registrada correctamente. Tu jornada está completa.'
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            mensaje: 'Error al registrar la salida.'
        });
    }
});

// CONSULTAR JORNADAS DEL EMPLEADO
app.get('/api/mis-jornadas', verificarRol('empleado'), async (req, res) => {
    try {
        const id = req.session.usuario.id_empleado;

        const [jornadas] = await db.execute(
            `SELECT
                DATE_FORMAT(fecha, '%Y-%m-%d') AS fecha,
                DATE_FORMAT(hora_entrada, '%H:%i:%s') AS hora_entrada,
                DATE_FORMAT(hora_inicio_descanso, '%H:%i:%s') AS hora_inicio_descanso,
                DATE_FORMAT(hora_fin_descanso, '%H:%i:%s') AS hora_fin_descanso,
                DATE_FORMAT(hora_salida, '%H:%i:%s') AS hora_salida,
                estado
             FROM jornadas
             WHERE id_empleado = ?
             ORDER BY fecha DESC`,
            [id]
        );

        res.json(jornadas);

    } catch (error) {
        console.error(error);

        res.status(500).json({
            mensaje: 'Error al consultar las jornadas.'
        });
    }
});

// ======================================
// SOLICITUDES DE MODIFICACIÓN
// ======================================

// Proteger la página de solicitudes
app.get('/solicitudes.html', verificarRol('empleado'), (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'solicitudes.html'));
});

// Registrar una solicitud
app.post('/api/solicitudes', verificarRol('empleado'), async (req, res) => {
    const idEmpleado = req.session.usuario.id_empleado;
    const idUsuario = req.session.usuario.id_usuario;
    const { tipo, motivo } = req.body;

    if (!motivo || !motivo.trim()) {
        return res.status(400).json({
            mensaje: 'Debes explicar el motivo de la solicitud.'
        });
    }

    if (!['horario', 'asistencia'].includes(tipo)) {
        return res.status(400).json({
            mensaje: 'Selecciona un tipo de modificación válido.'
        });
    }

    try {
        if (tipo === 'asistencia') {
            const { fecha, entrada, inicioDescanso, finDescanso, salida } = req.body;

            if (!fecha || !/^\d{4}-\d{2}-\d{2}$/.test(fecha)) {
                return res.status(400).json({
                    mensaje: 'Selecciona una fecha válida.'
                });
            }

            const convertirFecha = valor =>
                valor ? valor.replace('T', ' ') + ':00' : null;

            const entradaNueva = convertirFecha(entrada);
            const inicioNuevo = convertirFecha(inicioDescanso);
            const finNuevo = convertirFecha(finDescanso);
            const salidaNueva = convertirFecha(salida);

            if (!entradaNueva && !inicioNuevo && !finNuevo && !salidaNueva) {
                return res.status(400).json({
                    mensaje: 'Captura al menos un horario que deseas modificar.'
                });
            }

            const [jornadas] = await db.execute(
                `SELECT id_jornada, hora_entrada, hora_inicio_descanso,
                        hora_fin_descanso, hora_salida
                 FROM jornadas
                 WHERE id_empleado = ? AND fecha = ?`,
                [idEmpleado, fecha]
            );

            if (jornadas.length === 0) {
                return res.status(404).json({
                    mensaje: 'No existe una jornada registrada en esa fecha.'
                });
            }

            const jornada = jornadas[0];

            await db.execute(
                `INSERT INTO solicitudes_cambio (
                    id_empleado, id_usuario_solicitante, tipo,
                    id_jornada, fecha_efectiva,
                    entrada_anterior, salida_anterior,
                    inicio_descanso_anterior, fin_descanso_anterior,
                    entrada_solicitada, salida_solicitada,
                    inicio_descanso_solicitado, fin_descanso_solicitado,
                    motivo
                ) VALUES (?, ?, 'asistencia', ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
                [
                    idEmpleado, idUsuario, jornada.id_jornada, fecha,
                    jornada.hora_entrada, jornada.hora_salida,
                    jornada.hora_inicio_descanso, jornada.hora_fin_descanso,
                    entradaNueva, salidaNueva, inicioNuevo, finNuevo,
                    motivo.trim()
                ]
            );

        } else {
            const { dia, horaEntrada, horaSalida } = req.body;

            const dias = [
                'lunes', 'martes', 'miercoles', 'jueves',
                'viernes', 'sabado', 'domingo'
            ];

            if (!dias.includes(dia) ||
                !horaEntrada || !horaSalida ||
                horaSalida <= horaEntrada) {
                return res.status(400).json({
                    mensaje: 'Selecciona un día y un horario válido. La salida debe ser posterior a la entrada.'
                });
            }

            const [horarios] = await db.execute(
                `SELECT id_horario, hora_entrada, hora_salida
                 FROM horarios_laborales
                 WHERE id_empleado = ? AND dia_semana = ?`,
                [idEmpleado, dia]
            );

            const horario = horarios[0] || null;

            await db.execute(
                `INSERT INTO solicitudes_cambio (
                    id_empleado, id_usuario_solicitante, tipo,
                    id_horario, dia_semana,
                    hora_entrada_anterior, hora_salida_anterior,
                    hora_entrada_solicitada, hora_salida_solicitada,
                    motivo
                ) VALUES (?, ?, 'horario', ?, ?, ?, ?, ?, ?, ?)`,
                [
                    idEmpleado, idUsuario,
                    horario ? horario.id_horario : null,
                    dia,
                    horario ? horario.hora_entrada : null,
                    horario ? horario.hora_salida : null,
                    horaEntrada, horaSalida,
                    motivo.trim()
                ]
            );
        }

        res.status(201).json({
            mensaje: 'Solicitud enviada correctamente. Está pendiente de autorización.'
        });

    } catch (error) {
        console.error('Error al registrar solicitud:', error);
        res.status(500).json({
            mensaje: 'No se pudo registrar la solicitud.'
        });
    }
});

// Consultar únicamente las solicitudes del empleado que inició sesión
app.get('/api/mis-solicitudes', verificarRol('empleado'), async (req, res) => {
    try {
        const [solicitudes] = await db.execute(
            `SELECT id_solicitud, tipo, motivo, estado,
                    DATE_FORMAT(fecha_solicitud, '%d/%m/%Y %H:%i') AS fecha_solicitud
             FROM solicitudes_cambio
             WHERE id_empleado = ?
             ORDER BY fecha_solicitud DESC`,
            [req.session.usuario.id_empleado]
        );

        res.json(solicitudes);

    } catch (error) {
        console.error('Error al consultar solicitudes:', error);
        res.status(500).json({
            mensaje: 'No se pudieron consultar las solicitudes.'
        });
    }
});

// ======================================
// REVISION DE SOLICITUDES - ADMINISTRADOR
// ======================================

// Consultar todas las solicitudes
app.get('/api/solicitudes-pendientes', verificarRol('admin'), async (req, res) => {
    try {
        const [solicitudes] = await db.execute(
            `SELECT s.*, e.nombre, e.apellido,
                    DATE_FORMAT(s.fecha_solicitud, '%d/%m/%Y %H:%i') AS fecha_formateada
             FROM solicitudes_cambio s
             INNER JOIN empleados e ON s.id_empleado = e.id_empleado
             ORDER BY
                CASE WHEN s.estado = 'pendiente' THEN 0 ELSE 1 END,
                s.fecha_solicitud DESC`
        );

        res.json(solicitudes);
    } catch (error) {
        console.error(error);
        res.status(500).json({
            mensaje: 'Error al consultar las solicitudes.'
        });
    }
});

// Autorizar o rechazar una solicitud
app.post('/api/solicitudes/:id/resolver', verificarRol('admin'), async (req, res) => {
    const idSolicitud = Number(req.params.id);
    const idAdmin = req.session.usuario.id_usuario;
    const { decision, comentario } = req.body;

    if (!Number.isInteger(idSolicitud) || idSolicitud <= 0 ||
        !['autorizada', 'rechazada'].includes(decision)) {
        return res.status(400).json({
            mensaje: 'Datos de resolución inválidos.'
        });
    }

    if (decision === 'rechazada' && !comentario?.trim()) {
        return res.status(400).json({
            mensaje: 'Debes indicar el motivo del rechazo.'
        });
    }

    let conexion;

    try {
        conexion = await connection.promise().getConnection();
        await conexion.beginTransaction();

        const [filas] = await conexion.execute(
            `SELECT * FROM solicitudes_cambio
             WHERE id_solicitud = ?
             FOR UPDATE`,
            [idSolicitud]
        );

        if (filas.length === 0) {
            await conexion.rollback();
            return res.status(404).json({
                mensaje: 'La solicitud no existe.'
            });
        }

        const solicitud = filas[0];

        if (solicitud.estado !== 'pendiente') {
            await conexion.rollback();
            return res.status(400).json({
                mensaje: 'Esta solicitud ya fue atendida.'
            });
        }

        // Si se rechaza, no se modifica el horario ni la asistencia.
        if (decision === 'rechazada') {
            await conexion.execute(
                `UPDATE solicitudes_cambio
                 SET estado = 'rechazada',
                     id_administrador = ?,
                     comentario_administrador = ?,
                     fecha_respuesta = NOW()
                 WHERE id_solicitud = ?`,
                [idAdmin, comentario.trim(), idSolicitud]
            );

            await conexion.commit();

            return res.json({
                mensaje: 'Solicitud rechazada. Los registros originales no fueron modificados.'
            });
        }

        // AUTORIZAR CAMBIO DE ASISTENCIA
        if (solicitud.tipo === 'asistencia') {
            const [jornadas] = await conexion.execute(
                `SELECT * FROM jornadas
                 WHERE id_jornada = ? AND id_empleado = ?
                 FOR UPDATE`,
                [solicitud.id_jornada, solicitud.id_empleado]
            );

            if (jornadas.length === 0) {
                throw new Error('No se encontró la jornada relacionada.');
            }

            const jornada = jornadas[0];

            const anterior = {
                hora_entrada: jornada.hora_entrada,
                hora_inicio_descanso: jornada.hora_inicio_descanso,
                hora_fin_descanso: jornada.hora_fin_descanso,
                hora_salida: jornada.hora_salida
            };

            const nuevo = {
                hora_entrada: solicitud.entrada_solicitada ?? jornada.hora_entrada,
                hora_inicio_descanso: solicitud.inicio_descanso_solicitado ?? jornada.hora_inicio_descanso,
                hora_fin_descanso: solicitud.fin_descanso_solicitado ?? jornada.hora_fin_descanso,
                hora_salida: solicitud.salida_solicitada ?? jornada.hora_salida
            };

            const fechaHora = valor =>
                valor ? new Date(valor).getTime() : null;

            const entrada = fechaHora(nuevo.hora_entrada);
            const inicio = fechaHora(nuevo.hora_inicio_descanso);
            const fin = fechaHora(nuevo.hora_fin_descanso);
            const salida = fechaHora(nuevo.hora_salida);

            if (!entrada || !salida || salida <= entrada ||
                ((inicio === null) !== (fin === null)) ||
                (inicio !== null && (inicio <= entrada || fin <= inicio || fin >= salida))) {
                throw new Error('Los horarios solicitados no forman una jornada válida. Revisa entrada, descanso y salida.');
            }

            await conexion.execute(
                `UPDATE jornadas
                 SET hora_entrada = ?,
                     hora_inicio_descanso = ?,
                     hora_fin_descanso = ?,
                     hora_salida = ?,
                     estado = 'completa'
                 WHERE id_jornada = ?`,
                [
                    nuevo.hora_entrada,
                    nuevo.hora_inicio_descanso,
                    nuevo.hora_fin_descanso,
                    nuevo.hora_salida,
                    solicitud.id_jornada
                ]
            );

            await conexion.execute(
                `INSERT INTO historial_cambios (
                    id_solicitud, id_empleado, id_administrador,
                    tipo_cambio, valores_anteriores, valores_nuevos, motivo
                ) VALUES (?, ?, ?, 'asistencia', ?, ?, ?)`,
                [
                    idSolicitud,
                    solicitud.id_empleado,
                    idAdmin,
                    JSON.stringify(anterior),
                    JSON.stringify(nuevo),
                    solicitud.motivo
                ]
            );

        // AUTORIZAR CAMBIO DE HORARIO
        } else if (solicitud.tipo === 'horario') {
            const [horarios] = solicitud.id_horario
                ? await conexion.execute(
                    `SELECT * FROM horarios_laborales
                     WHERE id_horario = ? AND id_empleado = ?
                     FOR UPDATE`,
                    [solicitud.id_horario, solicitud.id_empleado]
                )
                : [[]];

            const anterior = horarios.length
                ? {
                    dia_semana: horarios[0].dia_semana,
                    hora_entrada: horarios[0].hora_entrada,
                    hora_salida: horarios[0].hora_salida
                }
                : null;

            let idHorario = solicitud.id_horario;

            if (idHorario) {
                await conexion.execute(
                    `UPDATE horarios_laborales
                     SET hora_entrada = ?, hora_salida = ?, activo = TRUE
                     WHERE id_horario = ? AND id_empleado = ?`,
                    [
                        solicitud.hora_entrada_solicitada,
                        solicitud.hora_salida_solicitada,
                        idHorario,
                        solicitud.id_empleado
                    ]
                );
            } else {
                const [insertado] = await conexion.execute(
                    `INSERT INTO horarios_laborales (
                        id_empleado, dia_semana, hora_entrada, hora_salida
                    ) VALUES (?, ?, ?, ?)`,
                    [
                        solicitud.id_empleado,
                        solicitud.dia_semana,
                        solicitud.hora_entrada_solicitada,
                        solicitud.hora_salida_solicitada
                    ]
                );

                idHorario = insertado.insertId;

                await conexion.execute(
                    `UPDATE solicitudes_cambio
                     SET id_horario = ?
                     WHERE id_solicitud = ?`,
                    [idHorario, idSolicitud]
                );
            }

            const nuevo = {
                dia_semana: solicitud.dia_semana,
                hora_entrada: solicitud.hora_entrada_solicitada,
                hora_salida: solicitud.hora_salida_solicitada
            };

            await conexion.execute(
                `INSERT INTO historial_cambios (
                    id_solicitud, id_empleado, id_administrador,
                    tipo_cambio, valores_anteriores, valores_nuevos, motivo
                ) VALUES (?, ?, ?, 'horario', ?, ?, ?)`,
                [
                    idSolicitud,
                    solicitud.id_empleado,
                    idAdmin,
                    JSON.stringify(anterior),
                    JSON.stringify(nuevo),
                    solicitud.motivo
                ]
            );
        }

        // Marcar la solicitud como autorizada
        await conexion.execute(
            `UPDATE solicitudes_cambio
             SET estado = 'autorizada',
                 id_administrador = ?,
                 comentario_administrador = ?,
                 fecha_respuesta = NOW()
             WHERE id_solicitud = ?`,
            [idAdmin, comentario?.trim() || null, idSolicitud]
        );

        await conexion.commit();

        res.json({
            mensaje: 'Solicitud autorizada. El cambio fue aplicado y guardado en el historial.'
        });

    } catch (error) {
        if (conexion) await conexion.rollback();

        console.error('Error al resolver solicitud:', error);

        res.status(400).json({
            mensaje: error.message || 'No se pudo resolver la solicitud.'
        });

    } finally {
        if (conexion) conexion.release();
    }
});

// ======================================
// ADMINISTRACION DE HORARIOS LABORALES
// ======================================

// Proteger la página de horarios
app.get('/horarios-admin.html', verificarRol('admin'), (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'horarios-admin.html'));
});

// Asignar o actualizar el horario de un empleado
app.post('/api/horarios', verificarRol('admin'), async (req, res) => {
    const { id_empleado, dia, entrada, salida } = req.body;

    const dias = [
        'lunes', 'martes', 'miercoles', 'jueves',
        'viernes', 'sabado', 'domingo'
    ];

    if (!Number.isInteger(Number(id_empleado)) ||
        Number(id_empleado) <= 0 ||
        !dias.includes(dia) ||
        !entrada || !salida || salida <= entrada) {
        return res.status(400).json({
            mensaje: 'Verifica el empleado, el día y las horas seleccionadas.'
        });
    }

    try {
        const [empleados] = await db.execute(
            `SELECT e.id_empleado
             FROM empleados e
             INNER JOIN usuarios u ON e.id_empleado = u.id_empleado
             WHERE e.id_empleado = ?
             AND e.activo = TRUE
             AND u.rol = 'empleado'`,
            [Number(id_empleado)]
        );

        if (empleados.length === 0) {
            return res.status(404).json({
                mensaje: 'El empleado no existe o está inactivo.'
            });
        }

        await db.execute(
            `INSERT INTO horarios_laborales
                (id_empleado, dia_semana, hora_entrada, hora_salida, activo)
             VALUES (?, ?, ?, ?, TRUE)
             ON DUPLICATE KEY UPDATE
                hora_entrada = VALUES(hora_entrada),
                hora_salida = VALUES(hora_salida),
                activo = TRUE`,
            [Number(id_empleado), dia, entrada, salida]
        );

        res.json({
            mensaje: 'Horario guardado correctamente.'
        });

    } catch (error) {
        console.error('Error al guardar horario:', error);
        res.status(500).json({
            mensaje: 'No se pudo guardar el horario.'
        });
    }
});

// Consultar los horarios de un empleado
app.get('/api/horarios/:id', verificarRol('admin'), async (req, res) => {
    const idEmpleado = Number(req.params.id);

    if (!Number.isInteger(idEmpleado) || idEmpleado <= 0) {
        return res.status(400).json({
            mensaje: 'Identificador de empleado inválido.'
        });
    }

    try {
        const [empleados] = await db.execute(
            `SELECT id_empleado
             FROM empleados
             WHERE id_empleado = ?`,
            [idEmpleado]
        );

        if (empleados.length === 0) {
            return res.status(404).json({
                mensaje: 'No se encontró el empleado.'
            });
        }

        const [horarios] = await db.execute(
            `SELECT id_horario, dia_semana,
                    TIME_FORMAT(hora_entrada, '%H:%i') AS hora_entrada,
                    TIME_FORMAT(hora_salida, '%H:%i') AS hora_salida,
                    activo
             FROM horarios_laborales
             WHERE id_empleado = ?
             ORDER BY FIELD(
                dia_semana,
                'lunes', 'martes', 'miercoles',
                'jueves', 'viernes', 'sabado', 'domingo'
             )`,
            [idEmpleado]
        );

        res.json(horarios);

    } catch (error) {
        console.error('Error al consultar horarios:', error);
        res.status(500).json({
            mensaje: 'No se pudieron consultar los horarios.'
        });
    }
});

// CONTAR JORNADAS PENDIENTES
app.get('/api/dashboard/jornadas-pendientes', verificarRol('admin'), async (req, res) => {
    try {
        const [resultado] = await db.execute(
            `SELECT COUNT(*) AS total
             FROM jornadas
             WHERE estado = 'pendiente'`
        );

        res.json({
            total: resultado[0].total
        });

    } catch (error) {
        console.error('Error al contar jornadas pendientes:', error);

        res.status(500).json({
            mensaje: 'No se pudieron consultar las jornadas pendientes.'
        });
    }
});

const PDFDocument = require('pdfkit');

// ======================================
// DESCARGAR REPORTE SEMANAL EN PDF
// ======================================
app.get('/api/reportes/semanal/pdf', verificarRol('admin'), async (req, res) => {

    const idEmpleado = Number(req.query.id_empleado);
    const fechaInicio = req.query.fecha_inicio;

    if (!Number.isInteger(idEmpleado) || idEmpleado <= 0 ||
        !fechaInicio ||
        !/^\d{4}-\d{2}-\d{2}$/.test(fechaInicio)) {

        return res.status(400).json({
            mensaje: 'Selecciona un empleado y una fecha válida.'
        });
    }

    try {

        const [empleados] = await db.execute(
            `SELECT e.id_empleado, e.nombre, e.apellido
             FROM empleados e
             INNER JOIN usuarios u ON e.id_empleado = u.id_empleado
             WHERE e.id_empleado = ? AND u.rol = 'empleado'`,
            [idEmpleado]
        );

        if (empleados.length === 0) {
            return res.status(404).json({
                mensaje: 'No se encontró el empleado.'
            });
        }

        const [filas] = await db.execute(
            `SELECT
                DATE_FORMAT(fecha, '%d/%m/%Y') AS fecha,
                DATE_FORMAT(hora_entrada, '%H:%i') AS entrada,
                DATE_FORMAT(hora_inicio_descanso, '%H:%i') AS inicio_descanso,
                DATE_FORMAT(hora_fin_descanso, '%H:%i') AS fin_descanso,
                DATE_FORMAT(hora_salida, '%H:%i') AS salida,
                estado,
                CASE
                    WHEN estado = 'completa'
                    AND hora_entrada IS NOT NULL
                    AND hora_salida IS NOT NULL
                    AND hora_salida > hora_entrada
                    AND (
                        (hora_inicio_descanso IS NULL AND hora_fin_descanso IS NULL)
                        OR
                        (
                            hora_inicio_descanso IS NOT NULL
                            AND hora_fin_descanso IS NOT NULL
                            AND hora_inicio_descanso > hora_entrada
                            AND hora_fin_descanso > hora_inicio_descanso
                            AND hora_fin_descanso < hora_salida
                        )
                    )
                    THEN
                        TIMESTAMPDIFF(SECOND, hora_entrada, hora_salida)
                        -
                        CASE
                            WHEN hora_inicio_descanso IS NOT NULL
                            THEN TIMESTAMPDIFF(
                                SECOND,
                                hora_inicio_descanso,
                                hora_fin_descanso
                            )
                            ELSE 0
                        END
                    ELSE NULL
                END AS segundos_trabajados
             FROM jornadas
             WHERE id_empleado = ?
             AND fecha >= ?
             AND fecha < DATE_ADD(?, INTERVAL 7 DAY)
             ORDER BY fecha ASC`,
            [idEmpleado, fechaInicio, fechaInicio]
        );

        function convertirHoras(segundos) {
            const horas = Math.floor(segundos / 3600);
            const minutos = Math.floor((segundos % 3600) / 60);

            return String(horas).padStart(2, '0') + ':' +
                   String(minutos).padStart(2, '0');
        }

        const doc = new PDFDocument({
            size: 'A4',
            layout: 'landscape',
            margin: 35
        });

        const nombreArchivo = `reporte_semanal_${idEmpleado}.pdf`;

        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader(
            'Content-Disposition',
            `attachment; filename="${nombreArchivo}"`
        );

        doc.pipe(res);

        const empleado = empleados[0];

        doc.fontSize(20)
           .fillColor('#c0447c')
           .text('SISTEMA DE REGISTRO Y CONTROL DE HORAS LABORALES', {
               align: 'center'
           });

        doc.moveDown();

        doc.fontSize(15)
           .fillColor('#333333')
           .text('REPORTE SEMANAL', { align: 'center' });

        doc.moveDown();

        doc.fontSize(11)
           .text(`Empleado: ${empleado.nombre} ${empleado.apellido}`);

        doc.text(`Periodo: ${fechaInicio} al ${new Date(
            new Date(fechaInicio + 'T00:00:00Z').getTime() + 6 * 86400000
        ).toISOString().slice(0, 10)}`);

        doc.moveDown();

        const columnas = [
            { titulo: 'Fecha', x: 35, ancho: 85 },
            { titulo: 'Entrada', x: 120, ancho: 75 },
            { titulo: 'Inicio descanso', x: 195, ancho: 105 },
            { titulo: 'Fin descanso', x: 300, ancho: 100 },
            { titulo: 'Salida', x: 400, ancho: 75 },
            { titulo: 'Horas', x: 475, ancho: 75 },
            { titulo: 'Estado', x: 550, ancho: 90 }
        ];

        let y = doc.y;

        doc.rect(35, y, 605, 25).fill('#f8dce9');

        doc.fillColor('#71334f').fontSize(9);

        columnas.forEach(col => {
            doc.text(col.titulo, col.x + 4, y + 8, {
                width: col.ancho - 8
            });
        });

        y += 25;

        let totalSegundos = 0;

        const inicio = new Date(fechaInicio + 'T00:00:00Z');

        for (let i = 0; i < 7; i++) {

            const fecha = new Date(inicio);
            fecha.setUTCDate(fecha.getUTCDate() + i);

            const fechaSQL = fecha.toISOString().slice(0, 10);

            const registro = filas.find(f => {
                const partes = f.fecha.split('/');
                return partes[2] + '-' + partes[1] + '-' + partes[0] === fechaSQL;
            });

            let entrada = '-';
            let inicioDescanso = '-';
            let finDescanso = '-';
            let salida = '-';
            let horas = '00:00';
            let estado = 'Sin registro';

            if (registro) {
                entrada = registro.entrada || '-';
                inicioDescanso = registro.inicio_descanso || '-';
                finDescanso = registro.fin_descanso || '-';
                salida = registro.salida || '-';

                if (registro.segundos_trabajados !== null) {
                    const segundos = Number(registro.segundos_trabajados);
                    totalSegundos += segundos;
                    horas = convertirHoras(segundos);
                    estado = 'Completa';
                } else {
                    horas = 'Pendiente';
                    estado = 'Pendiente';
                }
            }

            const valores = [
                { texto: fechaSQL, x: 35, ancho: 85 },
                { texto: entrada, x: 120, ancho: 75 },
                { texto: inicioDescanso, x: 195, ancho: 105 },
                { texto: finDescanso, x: 300, ancho: 100 },
                { texto: salida, x: 400, ancho: 75 },
                { texto: horas, x: 475, ancho: 75 },
                { texto: estado, x: 550, ancho: 90 }
            ];

            doc.rect(35, y, 605, 25)
               .lineWidth(0.5)
               .strokeColor('#d5dce5')
               .stroke();

            doc.fontSize(9).fillColor('#333333');

            valores.forEach(col => {
                doc.text(col.texto, col.x + 4, y + 8, {
                    width: col.ancho - 8
                });
            });

            y += 25;
        }

        doc.moveDown(2);

        doc.fontSize(14)
           .fillColor('#c0447c')
           .text(
               `TOTAL DE HORAS TRABAJADAS: ${convertirHoras(totalSegundos)}`
           );

        doc.end();

    } catch (error) {
        console.error('Error al generar PDF:', error);

        if (!res.headersSent) {
            res.status(500).json({
                mensaje: 'No se pudo generar el PDF.'
            });
        }
    }
});

// ======================================
// DESCARGAR REPORTE SEMANAL EN EXCEL
// ======================================
app.get('/api/reportes/semanal/excel', verificarRol('admin'), async (req, res) => {

    const idEmpleado = Number(req.query.id_empleado);
    const fechaInicio = req.query.fecha_inicio;

    if (!Number.isInteger(idEmpleado) || idEmpleado <= 0 ||
        !fechaInicio ||
        !/^\d{4}-\d{2}-\d{2}$/.test(fechaInicio)) {
        return res.status(400).json({
            mensaje: 'Selecciona un empleado y una fecha válida.'
        });
    }

    try {
        const [empleados] = await db.execute(
            `SELECT e.id_empleado, e.nombre, e.apellido
             FROM empleados e
             INNER JOIN usuarios u ON e.id_empleado = u.id_empleado
             WHERE e.id_empleado = ? AND u.rol = 'empleado'`,
            [idEmpleado]
        );

        if (empleados.length === 0) {
            return res.status(404).json({
                mensaje: 'No se encontró el empleado.'
            });
        }

        const [filas] = await db.execute(
            `SELECT
                DATE_FORMAT(fecha, '%d/%m/%Y') AS fecha,
                DATE_FORMAT(hora_entrada, '%H:%i') AS entrada,
                DATE_FORMAT(hora_inicio_descanso, '%H:%i') AS inicio_descanso,
                DATE_FORMAT(hora_fin_descanso, '%H:%i') AS fin_descanso,
                DATE_FORMAT(hora_salida, '%H:%i') AS salida,
                estado,
                CASE
                    WHEN estado = 'completa'
                    AND hora_entrada IS NOT NULL
                    AND hora_salida IS NOT NULL
                    AND hora_salida > hora_entrada
                    AND (
                        (hora_inicio_descanso IS NULL AND hora_fin_descanso IS NULL)
                        OR
                        (
                            hora_inicio_descanso IS NOT NULL
                            AND hora_fin_descanso IS NOT NULL
                            AND hora_inicio_descanso > hora_entrada
                            AND hora_fin_descanso > hora_inicio_descanso
                            AND hora_fin_descanso < hora_salida
                        )
                    )
                    THEN
                        TIMESTAMPDIFF(SECOND, hora_entrada, hora_salida)
                        -
                        CASE
                            WHEN hora_inicio_descanso IS NOT NULL
                            THEN TIMESTAMPDIFF(
                                SECOND,
                                hora_inicio_descanso,
                                hora_fin_descanso
                            )
                            ELSE 0
                        END
                    ELSE NULL
                END AS segundos_trabajados
             FROM jornadas
             WHERE id_empleado = ?
             AND fecha >= ?
             AND fecha < DATE_ADD(?, INTERVAL 7 DAY)
             ORDER BY fecha ASC`,
            [idEmpleado, fechaInicio, fechaInicio]
        );

        function convertirHoras(segundos) {
            const horas = Math.floor(segundos / 3600);
            const minutos = Math.floor((segundos % 3600) / 60);
            return String(horas).padStart(2, '0') + ':' +
                   String(minutos).padStart(2, '0');
        }

        const libro = new ExcelJS.Workbook();
        const hoja = libro.addWorksheet('Reporte semanal');

        const empleado = empleados[0];

        hoja.mergeCells('A1:G1');
        hoja.getCell('A1').value =
            'SISTEMA DE REGISTRO Y CONTROL DE HORAS LABORALES';
        hoja.getCell('A1').font = {
            bold: true,
            size: 16,
            color: { argb: 'FFC0447C' }
        };
        hoja.getCell('A1').alignment = { horizontal: 'center' };

        hoja.mergeCells('A2:G2');
        hoja.getCell('A2').value = 'REPORTE SEMANAL';
        hoja.getCell('A2').font = { bold: true, size: 14 };
        hoja.getCell('A2').alignment = { horizontal: 'center' };

        hoja.getCell('A4').value = 'Empleado:';
        hoja.getCell('B4').value =
            empleado.nombre + ' ' + empleado.apellido;

        hoja.getCell('A5').value = 'Periodo:';
        hoja.getCell('B5').value =
            fechaInicio + ' al ' +
            new Date(
                new Date(fechaInicio + 'T00:00:00Z').getTime() +
                6 * 86400000
            ).toISOString().slice(0, 10);

        const encabezados = [
            'Fecha',
            'Entrada',
            'Inicio descanso',
            'Fin descanso',
            'Salida',
            'Horas trabajadas',
            'Estado'
        ];

        const filaEncabezado = hoja.addRow(encabezados);

        filaEncabezado.eachCell(celda => {
            celda.font = { bold: true, color: { argb: 'FF71334F' } };
            celda.fill = {
                type: 'pattern',
                pattern: 'solid',
                fgColor: { argb: 'FFF8DCE9' }
            };
            celda.alignment = { horizontal: 'center' };
            celda.border = {
                bottom: { style: 'thin', color: { argb: 'FFD5DCE5' } }
            };
        });

        let totalSegundos = 0;
        const inicio = new Date(fechaInicio + 'T00:00:00Z');

        for (let i = 0; i < 7; i++) {
            const fecha = new Date(inicio);
            fecha.setUTCDate(fecha.getUTCDate() + i);

            const fechaSQL = fecha.toISOString().slice(0, 10);

            const registro = filas.find(f => {
                const partes = f.fecha.split('/');
                return partes[2] + '-' + partes[1] + '-' +
                       partes[0] === fechaSQL;
            });

            let horas = '00:00';
            let estado = 'Sin registro';

            if (registro) {
                if (registro.segundos_trabajados !== null) {
                    const segundos = Number(registro.segundos_trabajados);
                    totalSegundos += segundos;
                    horas = convertirHoras(segundos);
                    estado = 'Completa';
                } else {
                    horas = 'Pendiente';
                    estado = 'Pendiente';
                }
            }

            hoja.addRow([
                fechaSQL,
                registro?.entrada || '-',
                registro?.inicio_descanso || '-',
                registro?.fin_descanso || '-',
                registro?.salida || '-',
                horas,
                estado
            ]);
        }

        const filaTotal = hoja.addRow([
            '', '', '', '', 'TOTAL DE HORAS:',
            convertirHoras(totalSegundos), ''
        ]);

        filaTotal.font = {
            bold: true,
            color: { argb: 'FFC0447C' }
        };

        hoja.columns = [
            { width: 16 },
            { width: 14 },
            { width: 20 },
            { width: 18 },
            { width: 14 },
            { width: 20 },
            { width: 16 }
        ];

        hoja.eachRow(fila => {
            fila.eachCell(celda => {
                celda.alignment = {
                    vertical: 'middle',
                    horizontal: 'center'
                };
                celda.border = {
                    top: { style: 'thin', color: { argb: 'FFD5DCE5' } },
                    bottom: { style: 'thin', color: { argb: 'FFD5DCE5' } },
                    left: { style: 'thin', color: { argb: 'FFD5DCE5' } },
                    right: { style: 'thin', color: { argb: 'FFD5DCE5' } }
                };
            });
        });

        const nombreArchivo = `reporte_semanal_${idEmpleado}.xlsx`;

        res.setHeader(
            'Content-Type',
            'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
        );

        res.setHeader(
            'Content-Disposition',
            `attachment; filename="${nombreArchivo}"`
        );

        await libro.xlsx.write(res);
        res.end();

    } catch (error) {
        console.error('Error al generar Excel:', error);

        if (!res.headersSent) {
            res.status(500).json({
                mensaje: 'No se pudo generar el archivo Excel.'
            });
        }
    }
});

 // CONSULTAR ASISTENCIAS DE UN EMPLEADO
app.get('/api/empleados/:id/jornadas', verificarRol('admin'), async (req, res) => {

    const idEmpleado = Number(req.params.id);

    if (!Number.isInteger(idEmpleado) || idEmpleado <= 0) {
        return res.status(400).json({
            mensaje: 'Identificador de empleado inválido.'
        });
    }

    try {

        const [empleados] = await db.execute(
            `SELECT id_empleado
             FROM empleados
             WHERE id_empleado = ?`,
            [idEmpleado]
        );

        if (empleados.length === 0) {
            return res.status(404).json({
                mensaje: 'No se encontró el empleado.'
            });
        }

        const [jornadas] = await db.execute(
            `SELECT
                DATE_FORMAT(fecha, '%d/%m/%Y') AS fecha,
                DATE_FORMAT(hora_entrada, '%H:%i') AS entrada,
                DATE_FORMAT(hora_inicio_descanso, '%H:%i') AS inicio_descanso,
                DATE_FORMAT(hora_fin_descanso, '%H:%i') AS fin_descanso,
                DATE_FORMAT(hora_salida, '%H:%i') AS salida,
                estado
             FROM jornadas
             WHERE id_empleado = ?
             ORDER BY fecha DESC`,
            [idEmpleado]
        );

        res.json(jornadas);

    } catch (error) {

        console.error('Error al consultar asistencias:', error);

        res.status(500).json({
            mensaje: 'No se pudieron consultar las asistencias.'
        });
    }
});

// ======================================
// REPORTES SEMANALES
// ======================================

// Proteger la página de reportes
app.get('/reportes-admin.html', verificarRol('admin'), (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'reportes-admin.html'));
});

// Generar reporte semanal de un empleado
app.get('/api/reportes/semanal', verificarRol('admin'), async (req, res) => {
    const idEmpleado = Number(req.query.id_empleado);
    const fechaInicio = req.query.fecha_inicio;

    if (!Number.isInteger(idEmpleado) || idEmpleado <= 0 ||
        !fechaInicio ||
        !/^\d{4}-\d{2}-\d{2}$/.test(fechaInicio) ||
        new Date(fechaInicio + 'T00:00:00Z').toISOString?.().slice(0, 10) !== fechaInicio) {
        return res.status(400).json({
            mensaje: 'Selecciona un empleado y una fecha válida.'
        });
    }

    try {
        const [empleados] = await db.execute(
            `SELECT e.id_empleado, e.nombre, e.apellido
             FROM empleados e
             INNER JOIN usuarios u ON e.id_empleado = u.id_empleado
             WHERE e.id_empleado = ? AND u.rol = 'empleado'`,
            [idEmpleado]
        );

        if (empleados.length === 0) {
            return res.status(404).json({
                mensaje: 'No se encontró el empleado.'
            });
        }

        const [filas] = await db.execute(
            `SELECT
                DATE_FORMAT(fecha, '%Y-%m-%d') AS fecha,
                DATE_FORMAT(hora_entrada, '%H:%i') AS entrada,
                DATE_FORMAT(hora_inicio_descanso, '%H:%i') AS inicio_descanso,
                DATE_FORMAT(hora_fin_descanso, '%H:%i') AS fin_descanso,
                DATE_FORMAT(hora_salida, '%H:%i') AS salida,
                estado,

                CASE
                    WHEN estado = 'completa'
                    AND hora_entrada IS NOT NULL
                    AND hora_salida IS NOT NULL
                    AND hora_salida > hora_entrada
                    AND (
                        (hora_inicio_descanso IS NULL AND hora_fin_descanso IS NULL)
                        OR
                        (
                            hora_inicio_descanso IS NOT NULL
                            AND hora_fin_descanso IS NOT NULL
                            AND hora_inicio_descanso > hora_entrada
                            AND hora_fin_descanso > hora_inicio_descanso
                            AND hora_fin_descanso < hora_salida
                        )
                    )
                    THEN
                        TIMESTAMPDIFF(SECOND, hora_entrada, hora_salida)
                        -
                        CASE
                            WHEN hora_inicio_descanso IS NOT NULL
                            THEN TIMESTAMPDIFF(
                                SECOND,
                                hora_inicio_descanso,
                                hora_fin_descanso
                            )
                            ELSE 0
                        END
                    ELSE NULL
                END AS segundos_trabajados

             FROM jornadas
             WHERE id_empleado = ?
             AND fecha >= ?
             AND fecha < DATE_ADD(?, INTERVAL 7 DAY)
             ORDER BY fecha ASC`,
            [idEmpleado, fechaInicio, fechaInicio]
        );

        // Convertir segundos a horas y minutos
        function convertirHoras(segundos) {
            const horas = Math.floor(segundos / 3600);
            const minutos = Math.floor((segundos % 3600) / 60);

            return String(horas).padStart(2, '0') + ':' +
                   String(minutos).padStart(2, '0');
        }

        // Preparar los siete días de la semana
        const jornadas = [];
        let totalSegundos = 0;

        for (let i = 0; i < 7; i++) {
            const fecha = new Date(fechaInicio + 'T00:00:00Z');
            fecha.setUTCDate(fecha.getUTCDate() + i);

            const fechaTexto = fecha.toISOString().slice(0, 10);

            const registro = filas.find(f => f.fecha === fechaTexto);

            if (!registro) {
                jornadas.push({
                    fecha: fechaTexto,
                    entrada: null,
                    inicio_descanso: null,
                    fin_descanso: null,
                    salida: null,
                    horas_trabajadas: '00:00',
                    estado: 'Sin registro'
                });

            } else if (registro.segundos_trabajados === null) {
                jornadas.push({
                    fecha: registro.fecha,
                    entrada: registro.entrada,
                    inicio_descanso: registro.inicio_descanso,
                    fin_descanso: registro.fin_descanso,
                    salida: registro.salida,
                    horas_trabajadas: 'Pendiente',
                    estado: 'Pendiente'
                });

            } else {
                const segundos = Number(registro.segundos_trabajados);
                totalSegundos += segundos;

                jornadas.push({
                    fecha: registro.fecha,
                    entrada: registro.entrada,
                    inicio_descanso: registro.inicio_descanso,
                    fin_descanso: registro.fin_descanso,
                    salida: registro.salida,
                    horas_trabajadas: convertirHoras(segundos),
                    estado: 'Completa'
                });
            }
        }

        // Calcular fecha final
        const fechaFinal = new Date(fechaInicio + 'T00:00:00Z');
        fechaFinal.setUTCDate(fechaFinal.getUTCDate() + 6);

        res.json({
            empleado: empleados[0],
            fecha_inicio: fechaInicio,
            fecha_fin: fechaFinal.toISOString().slice(0, 10),
            jornadas,
            total_horas: convertirHoras(totalSegundos)
        });

    } catch (error) {
        console.error('Error al generar reporte:', error);

        res.status(500).json({
            mensaje: 'No se pudo generar el reporte semanal.'
        });
    }
});
// CONSULTAR HISTORIAL DE CAMBIOS
app.get('/api/historial-cambios', verificarRol('admin'), async (req, res) => {

    try {

        const [cambios] = await db.query(`
            SELECT
                h.id_cambio,
                CONCAT(e.nombre, ' ', e.apellido) AS empleado,
                CONCAT(u.nombre, ' ', u.apellido) AS administrador,
                h.tipo_cambio,
                h.valores_anteriores,
                h.valores_nuevos,
                h.motivo,
                DATE_FORMAT(h.fecha_cambio, '%d/%m/%Y %H:%i:%s') AS fecha_cambio
            FROM historial_cambios h
            INNER JOIN empleados e
                ON h.id_empleado = e.id_empleado
            INNER JOIN usuarios us
                ON h.id_administrador = us.id_usuario
            INNER JOIN empleados u
                ON us.id_empleado = u.id_empleado
            ORDER BY h.fecha_cambio DESC
        `);

        res.json(cambios);

    } catch (error) {

        console.error(error);

        res.status(500).json({
            mensaje: 'Error al consultar el historial de cambios.'
        });
    }
});
// PROTEGER PAGINA DE ADMINISTRACION DE ARCHIVOS
app.get('/archivos.html', verificarRol('admin'), (req, res) => {

    res.sendFile(path.join(__dirname, 'public', 'archivos.html'));

});
// ARCHIVOS PUBLICOS
app.use(express.static(path.join(__dirname, 'public')));

// PAGINA PRINCIPAL
app.get('/', (req, res) => {
    res.redirect('/login');
});

// COMPROBAR BASE DE DATOS
app.get('/api/estado', verificarRol('admin'), async (req, res) => {
    try {
        const [resultado] = await db.query(
            'SELECT DATABASE() AS base_datos'
        );

        res.json({
            mensaje: 'Servidor funcionando correctamente',
            base_datos: resultado[0].base_datos
        });

    } catch (error) {
        res.status(500).json({
            mensaje: 'Error al consultar la base de datos.'
        });
    }
});
// SUBIR ARCHIVOS PDF Y EXCEL
app.post(
    '/api/archivos/subir',
    verificarRol('admin'),
    subirArchivo.single('archivo'),
    async (req, res) => {

        try {

            if (!req.file) {
                return res.status(400).json({
                    mensaje: 'Debes seleccionar un archivo.'
                });
            }

            const fs = require('fs');

            const nombre = req.file.originalname;
            const tipo = req.file.mimetype;
            const ruta = req.file.path;
            const contenido = fs.readFileSync(ruta);

            await db.execute(
                `INSERT INTO archivos_sistema
                (nombre_archivo, tipo_archivo, ruta_archivo, contenido)
                VALUES (?, ?, ?, ?)`,
                [nombre, tipo, ruta, contenido]
            );

            res.json({
                mensaje: 'Archivo guardado correctamente en el servidor y en la base de datos.'
            });

        } catch (error) {

            console.error('Error al subir archivo:', error);

            res.status(500).json({
                mensaje: 'No se pudo guardar el archivo.'
            });

        }
    }
);
// CONSULTAR ARCHIVOS GUARDADOS
app.get('/api/archivos', verificarRol('admin'), async (req, res) => {

    try {

        const [archivos] = await db.execute(
            `SELECT id_archivo, nombre_archivo, tipo_archivo, fecha_subida
             FROM archivos_sistema
             ORDER BY fecha_subida DESC`
        );

        res.json(archivos);

    } catch (error) {

        console.error('Error al consultar archivos:', error);

        res.status(500).json({
            mensaje: 'No se pudieron consultar los archivos.'
        });

    }

});
// DESCARGAR ARCHIVOS
app.get('/api/archivos/descargar/:id', verificarRol('admin'), async (req, res) => {

    try {

        const id = Number(req.params.id);

        if (!Number.isInteger(id) || id <= 0) {
            return res.status(400).send('Identificador inválido.');
        }

        const [archivos] = await db.execute(
            `SELECT nombre_archivo, tipo_archivo, contenido
             FROM archivos_sistema
             WHERE id_archivo = ?`,
            [id]
        );

        if (archivos.length === 0) {
            return res.status(404).send('Archivo no encontrado.');
        }

        const archivo = archivos[0];

        res.setHeader('Content-Type', archivo.tipo_archivo);
        res.attachment(archivo.nombre_archivo);
        res.send(archivo.contenido);

    } catch (error) {

        console.error('Error al descargar archivo:', error);

        res.status(500).send('No se pudo descargar el archivo.');

    }

});

// ELIMINAR ARCHIVOS
app.delete('/api/archivos/:id', verificarRol('admin'), async (req, res) => {

    try {

        const id = Number(req.params.id);

        if (!Number.isInteger(id) || id <= 0) {
            return res.status(400).json({
                mensaje: 'Identificador inválido.'
            });
        }

        const [archivos] = await db.execute(
            'SELECT ruta_archivo FROM archivos_sistema WHERE id_archivo = ?',
            [id]
        );

        if (archivos.length === 0) {
            return res.status(404).json({
                mensaje: 'Archivo no encontrado.'
            });
        }

        await db.execute(
            'DELETE FROM archivos_sistema WHERE id_archivo = ?',
            [id]
        );

        const fs = require('fs');

        try {
            await fs.promises.unlink(archivos[0].ruta_archivo);
        } catch (error) {
            if (error.code !== 'ENOENT') {
                console.error('No se pudo eliminar el archivo del servidor:', error);
            }
        }

        res.json({
            mensaje: 'Archivo eliminado correctamente.'
        });

    } catch (error) {

        console.error('Error al eliminar archivo:', error);

        res.status(500).json({
            mensaje: 'No se pudo eliminar el archivo.'
        });

    }

});

// INICIAR SERVIDOR
const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
    console.log(`Servidor iniciado en http://localhost:${PORT}`);
});


