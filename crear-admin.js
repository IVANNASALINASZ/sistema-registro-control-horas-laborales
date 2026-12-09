
require('dotenv').config();

const mysql = require('mysql2/promise');
const bcrypt = require('bcrypt');
const readline = require('readline');

const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
});

function preguntar(texto) {
    return new Promise(resolve => {
        rl.question(texto, resolve);
    });
}

async function crearAdministrador() {
    let conexion;

    try {
        const nombre = await preguntar('Nombre: ');
        const apellido = await preguntar('Apellido: ');
        const usuario = await preguntar('Nombre de usuario: ');
        const contrasena = await preguntar('Contraseña: ');

        if (!nombre.trim() || !apellido.trim() ||
            !usuario.trim() || contrasena.length < 8) {
            throw new Error('Completa todos los campos. La contraseña debe tener al menos 8 caracteres.');
        }

        conexion = await mysql.createConnection({
            host: process.env.DB_HOST,
            user: process.env.DB_USER,
            password: process.env.DB_PASSWORD,
            database: process.env.DB_NAME
        });

        const hash = await bcrypt.hash(contrasena, 12);

        await conexion.beginTransaction();

        const [empleado] = await conexion.execute(
            `INSERT INTO empleados (nombre, apellido)
             VALUES (?, ?)`,
            [nombre.trim(), apellido.trim()]
        );

        await conexion.execute(
            `INSERT INTO usuarios
             (id_empleado, usuario, contrasena, rol)
             VALUES (?, ?, ?, 'admin')`,
            [empleado.insertId, usuario.trim(), hash]
        );

        await conexion.commit();

        console.log('\nAdministrador creado correctamente.');

    } catch (error) {
        if (conexion) {
            await conexion.rollback();
        }

        console.error('\nError:', error.message);

    } finally {
        if (conexion) await conexion.end();
        rl.close();
    }
}

crearAdministrador();
