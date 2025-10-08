#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <sstream>
#include <stdexcept>
#include <cstdint>
#include <limits>

using namespace std;

/* ------------------ EXCEPCIONES ------------------ */
struct ErrorArchivo : public runtime_error { ErrorArchivo(const string& m):runtime_error(m){} };
struct ErrorParametro : public runtime_error { ErrorParametro(const string& m):runtime_error(m){} };
struct ErrorAutenticacion : public runtime_error { ErrorAutenticacion(const string& m):runtime_error(m){} };

/* ------------------ FUNCIONES AUXILIARES ------------------ */
void limpiarEntrada() {
    cin.clear();
    cin.ignore(numeric_limits<streamsize>::max(), '\n');
}

/* ------------------ UTILIDADES BINARIAS ------------------ */
void escribirBitsEnArchivo(const string &bitstr, const string &nombreSalida) {
    ofstream out(nombreSalida, ios::binary);
    if (!out) throw ErrorArchivo("No se pudo abrir: " + nombreSalida);

    uint64_t longitudBits = bitstr.size();
    out.write(reinterpret_cast<const char*>(&longitudBits), sizeof(longitudBits));

    for (size_t i = 0; i < bitstr.size(); i += 8) {
        unsigned char byte = 0;
        for (int b = 0; b < 8; b++) {
            size_t idx = i + b;
            if (idx < bitstr.size() && bitstr[idx] == '1') byte |= (1 << (7 - b));
        }
        out.put(byte);
    }
}

string leerArchivoABits(const string &nombre) {
    ifstream in(nombre, ios::binary);
    if (!in) throw ErrorArchivo("No se pudo abrir: " + nombre);

    string bits; char c;
    while (in.get(c)) {
        unsigned char b = (unsigned char)c;
        for (int i = 7; i >= 0; i--) bits.push_back((b & (1 << i)) ? '1' : '0');
    }
    return bits;
}

string leerArchivoCodificadoABits(const string &nombre, uint64_t &longitudBits) {
    ifstream in(nombre, ios::binary);
    if (!in) throw ErrorArchivo("No se pudo abrir: " + nombre);

    in.read(reinterpret_cast<char*>(&longitudBits), sizeof(longitudBits));

    string bits; char c;
    while (in.get(c)) {
        unsigned char b = (unsigned char)c;
        for (int i = 7; i >= 0; i--) bits.push_back((b & (1 << i)) ? '1' : '0');
    }

    if (bits.size() > longitudBits) bits.resize(longitudBits);
    return bits;
}

/* ------------------ METODOS DE CODIFICACION ------------------ */
string invertirTodo(const string &g) {
    string r = g;
    for (char &c : r) c = (c == '0' ? '1' : '0');
    return r;
}

string invertirEnGrupos(const string &g, int tamGrupo) {
    string r = g;
    for (size_t i = 0; i < g.size(); i += tamGrupo)
        for (size_t j = 0; j < tamGrupo && i + j < g.size(); j++)
            r[i + j] = (g[i + j] == '0' ? '1' : '0');
    return r;
}

string metodo1_codificar(const string &bits, int n) {
    vector<string> grupos;
    for (size_t i = 0; i < bits.size(); i += n)
        grupos.push_back(bits.substr(i, n));

    if (grupos.empty()) return "";

    string salida = invertirTodo(grupos[0]);

    for (size_t k = 1; k < grupos.size(); k++) {
        int unos = 0, ceros = 0;
        for (char c : grupos[k - 1]) (c == '1') ? unos++ : ceros++;

        if (unos == ceros) salida += invertirTodo(grupos[k]);
        else if (ceros > unos) salida += invertirEnGrupos(grupos[k], 2);
        else salida += invertirEnGrupos(grupos[k], 3);
    }
    return salida;
}

string metodo1_decodificar(const string &bits, int n) {
    vector<string> codificados;
    for (size_t i = 0; i < bits.size(); i += n)
        codificados.push_back(bits.substr(i, n));

    if (codificados.empty()) return "";

    string salida = invertirTodo(codificados[0]);

    for (size_t k = 1; k < codificados.size(); k++) {
        string anterior = salida.substr((k - 1) * n, n);
        int unos = 0, ceros = 0;
        for (char c : anterior) (c == '1') ? unos++ : ceros++;

        if (unos == ceros) salida += invertirTodo(codificados[k]);
        else if (ceros > unos) salida += invertirEnGrupos(codificados[k], 2);
        else salida += invertirEnGrupos(codificados[k], 3);
    }
    return salida;
}

string metodo2_codificar(const string &bits, int n) {
    string salida;
    for (size_t i = 0; i < bits.size(); i += n) {
        string g = bits.substr(i, n), e(g.size(), '0');
        for (size_t j = 0; j < g.size(); j++) e[j] = g[(j == 0) ? g.size() - 1 : j - 1];
        salida += e;
    }
    return salida;
}

string metodo2_decodificar(const string &bits, int n) {
    string salida;
    for (size_t i = 0; i < bits.size(); i += n) {
        string g = bits.substr(i, n), d(g.size(), '0');
        for (size_t j = 0; j < g.size(); j++) d[j] = g[(j + 1) % g.size()];
        salida += d;
    }
    return salida;
}

/* ------------------ ENCRIPTACION SIMPLE (XOR) ------------------ */
const unsigned char CLAVE_XOR = 0xAB;

void guardarSudo(const string &archivo, const string &usuario, const string &clave) {
    string combinado = usuario + ":" + clave;
    string enc;
    for (unsigned char c : combinado) enc.push_back(c ^ CLAVE_XOR);

    ofstream out(archivo, ios::binary);
    if (!out) throw ErrorArchivo("No se pudo crear sudo.bin");
    out.write(enc.data(), enc.size());
}

pair<string,string> leerSudo(const string &archivo) {
    ifstream in(archivo, ios::binary);
    if (!in) throw ErrorArchivo("No se pudo abrir sudo.bin");
    string enc((istreambuf_iterator<char>(in)), istreambuf_iterator<char>());
    string dec;
    for (unsigned char c : enc) dec.push_back(c ^ CLAVE_XOR);
    size_t pos = dec.find(':');
    if (pos == string::npos) throw ErrorAutenticacion("Formato invalido en sudo.bin");
    return {dec.substr(0,pos), dec.substr(pos+1)};
}

void guardarUsuarios(const string &archivo, const string &textoPlano) {
    string enc;
    for (unsigned char c : textoPlano) enc.push_back(c ^ CLAVE_XOR);
    ofstream out(archivo, ios::binary);
    if (!out) throw ErrorArchivo("No se pudo escribir usuarios.bin");
    out.write(enc.data(), enc.size());
}

string leerUsuarios(const string &archivo) {
    ifstream in(archivo, ios::binary);
    if (!in) return "";
    string enc((istreambuf_iterator<char>(in)), istreambuf_iterator<char>());
    string dec;
    for (unsigned char c : enc) dec.push_back(c ^ CLAVE_XOR);
    return dec;
}

/* ------------------ SISTEMA BANCO ------------------ */
void registrarUsuario(const string &archivoUsuarios) {
    string cedula, clave;
    long long saldo;

    cout << "Ingrese cedula: ";
    cin >> cedula;
    cout << "Ingrese clave: ";
    cin >> clave;

    cout << "Ingrese saldo inicial: ";
    if (!(cin >> saldo) || saldo < 0) {
        cout << "Error: el saldo debe ser un numero mayor o igual a 0.\n";
        limpiarEntrada();
        return;
    }

    string usuarios = leerUsuarios(archivoUsuarios);
    istringstream is(usuarios);
    string linea;
    while (getline(is, linea)) {
        size_t p1 = linea.find(',');
        if (linea.substr(0,p1) == cedula) {
            cout << "Error: ya existe un usuario con esa cedula.\n";
            return;
        }
    }

    ostringstream oss;
    oss << cedula << "," << clave << "," << saldo << "\n";
    usuarios += oss.str();

    guardarUsuarios(archivoUsuarios, usuarios);
    cout << "Usuario registrado con exito.\n";
}

bool loginAdmin(const string &archivoSudo) {
    string u, p;
    cout << "Ingrese usuario admin: ";
    cin >> u;
    cout << "Ingrese clave admin: ";
    cin >> p;
    auto datos = leerSudo(archivoSudo);
    if (datos.first == u && datos.second == p) {
        cout << "Login administrador exitoso.\n";
        return true;
    }
    cout << "Credenciales invalidas.\n";
    return false;
}

void menuUsuario(const string &archivoUsuarios) {
    string ced, clave;
    cout << "Ingrese cedula: ";
    cin >> ced;
    cout << "Ingrese clave: ";
    cin >> clave;

    string usuarios = leerUsuarios(archivoUsuarios);
    if (usuarios.empty()) {
        cout << "No hay usuarios registrados.\n";
        return;
    }

    vector<string> lineas;
    istringstream is(usuarios);
    string L;
    while (getline(is, L)) if (!L.empty()) lineas.push_back(L);

    int idx = -1;
    for (size_t i = 0; i < lineas.size(); i++) {
        size_t p1 = lineas[i].find(',');
        size_t p2 = lineas[i].find(',', p1 + 1);
        if (lineas[i].substr(0, p1) == ced && lineas[i].substr(p1+1, p2-p1-1) == clave) {
            idx = i;
        }
    }
    if (idx == -1) {
        cout << "Credenciales invalidas.\n";
        return;
    }

    while (true) {
        cout << "\n1) Consultar saldo\n2) Retirar\n3) Salir\nOpcion: ";
        int op;
        if (!(cin >> op)) {
            cout << "Entrada invalida.\n";
            limpiarEntrada();
            continue;
        }
        if (op == 3) break;

        string linea = lineas[idx];
        size_t p1 = linea.find(',');
        size_t p2 = linea.find(',', p1+1);
        string c = linea.substr(0,p1);
        string pass = linea.substr(p1+1, p2-p1-1);
        long long saldo = stoll(linea.substr(p2+1));

        if (op == 1) {
            cout << "Saldo actual: " << saldo << "\n";
        }
        else if (op == 2) {
            cout << "Ingrese monto a retirar: ";
            long long m;
            if (!(cin >> m) || m <= 0) {
                cout << "Error: monto invalido.\n";
                limpiarEntrada();
                continue;
            }
            if (m > saldo) {
                cout << "Fondos insuficientes.\n";
                continue;
            }
            saldo -= m;
            cout << "Retiro exitoso. Nuevo saldo: " << saldo << "\n";
        }
        else {
            cout << "Opcion invalida.\n";
            continue;
        }

        ostringstream ns;
        ns << c << "," << pass << "," << saldo;
        lineas[idx] = ns.str();
        string all;
        for (auto &li : lineas) all += li + "\n";
        guardarUsuarios(archivoUsuarios, all);
    }
}

/* ------------------ FUNCIONES PRINCIPALES ------------------ */
void codificarArchivo(const string &entrada, const string &salida, int n, int metodo) {
    string b = leerArchivoABits(entrada), enc;
    if (metodo == 1) enc = metodo1_codificar(b, n);
    else enc = metodo2_codificar(b, n);
    escribirBitsEnArchivo(enc, salida);
}

void decodificarArchivo(const string &entrada, const string &salida, int n, int metodo) {
    uint64_t len;
    string b = leerArchivoCodificadoABits(entrada, len), dec;
    if (metodo == 1) dec = metodo1_decodificar(b, n);
    else dec = metodo2_decodificar(b, n);

    ofstream o(salida, ios::binary);
    for (size_t i = 0; i < dec.size(); i += 8) {
        unsigned char byte = 0;
        for (int j = 0; j < 8; j++)
            if (i + j < dec.size() && dec[i + j] == '1') byte |= (1 << (7 - j));
        o.put(byte);
    }
}

/* ------------------ MAIN ------------------ */
int main() {
    string archivoSudo = "sudo.bin";
    string archivoUsuarios = "usuarios.bin";

    // Crear sudo.bin si no existe
    ifstream chk(archivoSudo);
    if (!chk) {
        cout << "[INFO] sudo.bin no encontrado. Creando con usuario=admin, clave=admin\n";
        guardarSudo(archivoSudo, "admin", "admin");
    }

    while (true) {
        cout << "\n=== MENU PRINCIPAL (Version string)===\n";
        cout << "1) Codificar archivo\n";
        cout << "2) Decodificar archivo\n";
        cout << "3) Administrador\n";
        cout << "4) Usuario\n";
        cout << "5) Salir\nOpcion: ";

        int op;
        if (!(cin >> op)) {
            cout << "Entrada invalida.\n";
            limpiarEntrada();
            continue;
        }

        if (op == 1) {
            string a, b; int n, m;
            cout << "Ingrese archivo de entrada: "; cin >> a;
            cout << "Ingrese archivo de salida: "; cin >> b;
            cout << "Ingrese tamano del grupo (n): "; cin >> n;
            cout << "Ingrese metodo (1 o 2): "; cin >> m;
            codificarArchivo(a, b, n, m);
            cout << "Archivo codificado correctamente.\n";
        }
        else if (op == 2) {
            string a, b; int n, m;
            cout << "Ingrese archivo codificado: "; cin >> a;
            cout << "Ingrese archivo de salida: "; cin >> b;
            cout << "Ingrese tamano del grupo (n): "; cin >> n;
            cout << "Ingrese metodo (1 o 2): "; cin >> m;
            decodificarArchivo(a, b, n, m);
            cout << "Archivo decodificado correctamente.\n";
        }
        else if (op == 3) {
            if (loginAdmin(archivoSudo)) {
                char c;
                cout << "Desea registrar un usuario? (s/n): ";
                cin >> c;
                if (c == 's' || c == 'S') registrarUsuario(archivoUsuarios);
            }
        }
        else if (op == 4) {
            menuUsuario(archivoUsuarios);
        }
        else if (op == 5) {
            cout << "Saliendo...\n";
            break;
        }
        else {
            cout << "Opcion invalida.\n";
        }
    }

    return 0;
}
