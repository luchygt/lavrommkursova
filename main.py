import streamlit as strl
import networkx as nx
import plotly.graph_objects as go
import pandas as pd
import random

# Налаштування сторінки Streamlit
strl.set_page_config(
    page_title="Моделювання кіберстійкості мережі",
    layout="wide",
    initial_sidebar_state="expanded"
)

# --- МАТЕМАТИЧНА ТА АЛГОРИТМІЧНА МОДЕЛЬ ---
class CyberResilienceSimulator:
    def __init__(self):
        self.G = nx.DiGraph()

    def generate_default_network(self):
        """
        Генерація базової топології мережі: 4 сегменти, 9 вузлів.
        """
        self.G.clear()
        nodes_data = [
            ("Web_Server", "DMZ", 4), ("Proxy", "DMZ", 3),
            ("User_PC_1", "LAN_Office", 2), ("User_PC_2", "LAN_Office", 2), ("File_Share", "LAN_Office", 3),
            ("DB_Server", "Confidential_Zone", 5), ("HR_System", "Confidential_Zone", 4),
            ("IoT_Device", "IoT_Guest", 1), ("Smart_TV", "IoT_Guest", 1)
        ]
        for node_id, segment, criticality in nodes_data:
            self.G.add_node(node_id, segment=segment, criticality=criticality, status="Secure")

        edges = [
            ("Web_Server", "DB_Server"), ("Proxy", "User_PC_1"), ("Proxy", "User_PC_2"),
            ("User_PC_1", "File_Share"), ("User_PC_2", "File_Share"),
            ("User_PC_1", "DB_Server"), ("HR_System", "DB_Server"),
            ("IoT_Device", "User_PC_1"), ("Smart_TV", "User_PC_2")
        ]
        self.G.add_edges_from(edges)

    def apply_segmentation_policies(self, seg_efficiencies, p_vuln):
        """
        Динамічне призначення ймовірностей пробиття (p_breach) для кожного ребра графа
        на основі рівня ефективності екранування та заданого значення P_vuln.
        """
        for src, dst in self.G.edges():
            src_seg = self.G.nodes[src]['segment']
            dst_seg = self.G.nodes[dst]['segment']
            
            if src_seg != dst_seg:
                ef_fw = seg_efficiencies.get(dst_seg, 0.0)
                p_breach = p_vuln * (1.0 - ef_fw)
            else:
                # Внутрішній сегмент піддається базовому ризику вразливості хостів
                p_breach = p_vuln 
                
            self.G.edges[src, dst]['p_breach'] = round(p_breach, 3)

    def run_single_bfs_attack(self, start_node, max_steps):
        """
        Одинична симуляція латерального поширення загрози ймовірнісним алгоритмом BFS.
        """
        for node in self.G.nodes:
            self.G.nodes[node]['status'] = "Secure"

        if start_node not in self.G:
            return
            
        self.G.nodes[start_node]['status'] = "Infected"
        queue = [start_node]
        steps = 0
        
        while queue and steps < max_steps:
            current = queue.pop(0)
            
            for neighbor in self.G.successors(current):
                if self.G.nodes[neighbor]['status'] == "Secure":
                    p_breach = self.G.edges[current, neighbor]['p_breach']
                    
                    if random.random() <= p_breach:
                        self.G.nodes[neighbor]['status'] = "Infected"
                        queue.append(neighbor)
                    else:
                        self.G.nodes[neighbor]['status'] = "Isolated"
            steps += 1

    def calculate_cri(self, p_breach_perimeter, w_seg=0.4, w_cov=0.3, w_lat=0.3):
        """
        Розрахунок індексу кіберстійкості (CRI) для поточної матриці станів графа.
        """
        total_nodes = len(self.G.nodes)
        infected_nodes = sum(1 for n in self.G.nodes.values() if n['status'] == "Infected")
        
        total_criticality = sum(n['criticality'] for n in self.G.nodes.values())
        saved_criticality = sum(n['criticality'] for n in self.G.nodes.values() if n['status'] != "Infected")
        
        coverage_rate = saved_criticality / total_criticality if total_criticality > 0 else 0
        lateral_spread = infected_nodes / total_nodes if total_nodes > 0 else 0
        
        cri = (1.0 - p_breach_perimeter) * w_seg + coverage_rate * w_cov + (1.0 - lateral_spread) * w_lat
        return round(cri, 3), round(coverage_rate * 100, 1), round(lateral_spread * 100, 1)

    def run_monte_carlo_analysis(self, start_node, max_steps, p_perimeter, iterations=500):
        """
        Масовий запуск симуляцій для отримання стабільних середніх значень метрик.
        """
        cri_results = []
        coverage_results = []
        spread_results = []
        
        for _ in range(iterations):
            self.run_single_bfs_attack(start_node, max_steps)
            cri, cov, spread = self.calculate_cri(p_perimeter)
            cri_results.append(cri)
            coverage_results.append(cov)
            spread_results.append(spread)
            
        return {
            "mean_cri": sum(cri_results) / iterations,
            "mean_coverage": sum(coverage_results) / iterations,
            "mean_spread": sum(spread_results) / iterations
        }

# --- ВЕБ-ІНТЕРФЕЙС STREAMLIT ---
strl.title("📊 Симулятор сегментації мережі та аналізу кіберстійкості (CRI)")

if 'sim' not in strl.session_state:
    strl.session_state.sim = CyberResilienceSimulator()
    strl.session_state.sim.generate_default_network()

sim = strl.session_state.sim

# БОКОВА ПАНЕЛЬ КЕРУВАННЯ
strl.sidebar.header("🛡️ Налаштування сегментації (Firewall)")
strl.sidebar.markdown("Вкажіть рівень ефективності фільтрації ($E_{fw}$) для кожного сегмента (0 - відсутній захист, 1 - абсолютна ізоляція):")

segments = ["DMZ", "LAN_Office", "Confidential_Zone", "IoT_Guest"]
efficiencies = {}
for seg in segments:
    default_val = 0.8 if seg == "Confidential_Zone" else 0.1
    efficiencies[seg] = strl.sidebar.slider(f"Ефективність захисту {seg}", 0.0, 1.0, default_val, 0.05)

# Редагування коефіцієнта вразливості системи (P_vuln)
strl.sidebar.header("🪲 Параметри системних вразливостей")
p_vuln = strl.sidebar.slider("Ймовірність експлуатації вразливостей ($P_{vuln}$)", 0.0, 1.0, 0.80, 0.05)

strl.sidebar.header("🎯 Параметри загрози та моделювання")
entry_point = strl.sidebar.selectbox("Точка початкового зламу (Вектор атаки)", list(sim.G.nodes.keys()), index=7)
p_perimeter = strl.sidebar.slider("Ймовірність пробиття периметра ($P_{breach}$)", 0.0, 1.0, 0.4, 0.05)
max_steps = strl.sidebar.slider("Максимальна глибина поширення (кроків BFS)", 1, 10, 4)

# Застосування налаштувань (Тепер передається обраний p_vuln)
sim.apply_segmentation_policies(efficiencies, p_vuln)

# ГОЛОВНИЙ ЕКРАН: РОЗРАХУНОК СИМУЛЯЦІЙ
sim.run_single_bfs_attack(entry_point, max_steps)
single_cri, single_cov, single_spread = sim.calculate_cri(p_perimeter)

with strl.spinner('Проведення аналізу Монте-Карло (500 ітерацій)...'):
    mc_stats = sim.run_monte_carlo_analysis(entry_point, max_steps, p_perimeter, iterations=500)

# ВИВЕДЕННЯ ІНТЕГРАЛЬНИХ МЕТРИК У ДАШБОРД
strl.subheader("📈 Аналітичні показники кіберстійкості інфраструктури")
m1, m2, m3 = strl.columns(3)
with m1:
    strl.metric(label="Індекс кіберстійкості (CRI)", value=f"{mc_stats['mean_cri']:.3f}", 
              delta=f"Поточний тест: {single_cri:.3f}")
with m2:
    strl.metric(label="Врятовано критичних активів", value=f"{mc_stats['mean_coverage']:.1f}%", 
              delta=f"Поточний тест: {single_cov}%")
with m3:
    strl.metric(label="Масштаб ураження мережі", value=f"{mc_stats['mean_spread']:.1f}%", 
              delta=f"Поточний тест: {single_spread}%", delta_color="inverse")

# ВЕРДИКТ СИСТЕМИ ЩОДО СТАНУ БЕЗПЕКИ
if mc_stats['mean_cri'] >= 0.7:
    strl.success("🟢 **ВИСОКИЙ РІВЕНЬ КІБЕРСТІЙКОСТІ.** Сегментація надійно локалізує загрозу. Критична зона захищена.")
elif 0.4 <= mc_stats['mean_cri'] < 0.7:
    strl.warning("🟡 **СЕРЕДНІЙ РІВЕНЬ КІБЕРСТІЙКОСТІ.** Загроза стримується частково, є ризик витоку даних з суміжних зон.")
else:
    strl.error("🔴 **КРИТИЧНИЙ РІВЕНЬ СТІЙКОСТІ.** Мережа вразлива до тотального зараження. Необхідно посилити Firewall!")

strl.markdown("---")

# ВІЗУАЛІЗАЦІЯ ТОПОЛОГІЇ ЧЕРЕЗ PLOTLY
strl.subheader("🌐 Інтерактивна топологія та поточний стан компрометації мережі")
pos = nx.spring_layout(sim.G, seed=42)

edge_x = []
edge_y = []
for edge in sim.G.edges():
    x0, y0 = pos[edge[0]]
    x1, y1 = pos[edge[1]]
    edge_x.extend([x0, x1, None])
    edge_y.extend([y0, y1, None])

edge_trace = go.Scatter(x=edge_x, y=edge_y, line=dict(width=1.5, color='#888'), hoverinfo='none', mode='lines')

node_x = []
node_y = []
node_color = []
node_text = []
node_size = []
color_map = {"Secure": "#2ecc71", "Infected": "#e74c3c", "Isolated": "#f39c12"}

for node in sim.G.nodes():
    x, y = pos[node]
    node_x.append(x)
    node_y.append(y)
    status = sim.G.nodes[node]['status']
    node_color.append(color_map[status])
    crit = sim.G.nodes[node]['criticality']
    seg = sim.G.nodes[node]['segment']
    node_text.append(f"Вузол: {node}<br>Сегмент: {seg}<br>Критичність: {crit}/5<br>Статус: {status}")
    node_size.append(20 + crit * 5)

node_trace = go.Scatter(
    x=node_x, y=node_y, mode='markers+text', text=list(sim.G.nodes.keys()),
    textposition="top center", hoverinfo='text', hovertext=node_text,
    marker=dict(showscale=False, color=node_color, size=node_size, line=dict(width=2, color='white'))
)

fig = go.Figure(data=[edge_trace, node_trace],
             layout=go.Layout(
                showlegend=False, hovermode='closest',
                margin=dict(b=0, l=0, r=0, t=40),
                xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                yaxis=dict(showgrid=False, zeroline=False, showticklabels=False)
             ))
strl.plotly_chart(fig, use_container_width=True)

strl.markdown("---")

# ДИНАМІЧНИЙ МАТЕМАТИЧНИЙ РОЗРАХУНОК CRI
strl.subheader("🧮 Поточний математичний розрахунок показника кіберстійкості")

total_nodes = len(sim.G.nodes)
infected_nodes = sum(1 for n in sim.G.nodes.values() if n['status'] == "Infected")
total_crit = sum(n['criticality'] for n in sim.G.nodes.values())
saved_crit = sum(n['criticality'] for n in sim.G.nodes.values() if n['status'] != "Infected")

current_cov = round(saved_crit / total_crit, 3) if total_crit > 0 else 0
current_spread = round(infected_nodes / total_nodes, 3) if total_nodes > 0 else 0

# Динамічний перерахунок P_ij на основі обраного значення p_vuln з повзунка
p_dmz = round(p_vuln * (1.0 - efficiencies["DMZ"]), 3)
p_lan = round(p_vuln * (1.0 - efficiencies["LAN_Office"]), 3)
p_conf = round(p_vuln * (1.0 - efficiencies["Confidential_Zone"]), 3)
p_iot = round(p_vuln * (1.0 - efficiencies["IoT_Guest"]), 3)

col_left, col_right = strl.columns(2)

with col_left:
    strl.markdown(f"""
    #### ⚙️ Динамічний розрахунок ймовірностей поширення ($P_{{ij}}$)
    Ймовірність переходу загрози між сегментами автоматично підлаштовується під встановлену ефективність Firewall ($E_{{fw}}$) та рівень системних вразливостей ($P_{{vuln}} = {p_vuln:.2f}$):
    
    * **Шлях в DMZ:** $P_{{ij}} = {p_vuln:.2f} \\cdot (1.0 - {efficiencies["DMZ"]:.2f}) =$ **{p_dmz}**
    * **Шлях в LAN_Office:** $P_{{ij}} = {p_vuln:.2f} \\cdot (1.0 - {efficiencies["LAN_Office"]:.2f}) =$ **{p_lan}**
    * **Шлях в Confidential_Zone:** $P_{{ij}} = {p_vuln:.2f} \\cdot (1.0 - {efficiencies["Confidential_Zone"]:.2f}) =$ **{p_conf}**
    * **Шлях в IoT_Guest:** $P_{{ij}} = {p_vuln:.2f} \\cdot (1.0 - {efficiencies["IoT_Guest"]:.2f}) =$ **{p_iot}**
    """)

with col_right:
    strl.markdown(f"""
    #### 📊 Обчислення фінального індексу CRI
    Індекс кіберстійкості ($CRI$) обчислюється автоматично на основі згортки трьох нормалізованих критеріїв безпеки:
    
    $$\\text{{CRI}} = (1 - P_{{breach}}) \\cdot 0.4 + C_{{survival}} \\cdot 0.3 + (1 - L_{{spread}}) \\cdot 0.3$$
    
    **Поточні обчислення значень параметрів у моделі:**
    1. **Стійкість периметра:** $1 - P_{{breach}} = 1 - {p_perimeter} = {round(1 - p_perimeter, 2)}$ *(Вага: 0.4)* [cite: 83-84]
    2. **Збереження критичних активів ($C_{{survival}}$):** $\\frac{{{saved_crit}}}{{{total_crit}}} = {current_cov}$ *(Вага: 0.3)*
    3. **Стримування латерального ураження ($1 - L_{{spread}}$):** $1 - \\frac{{{infected_nodes}}}{{{total_nodes}}} = 1 - {current_spread} = {round(1 - current_spread, 3)}$ *(Вага: 0.3)*
    
    $$\\text{{CRI}} = ({round(1 - p_perimeter, 2)} \\cdot 0.4) + ({current_cov} \\cdot 0.3) + ({round(1 - current_spread, 3)} \\cdot 0.3) = {single_cri}$$
    """)

strl.markdown("---")
strl.subheader("📊 Поточний стан елементів інфраструктури")

nodes_report = []
for node, attrs in sim.G.nodes(data=True):
    nodes_report.append({
        "Ідентифікатор вузла": node,
        "Мережевий сегмент": attrs['segment'],
        "Критичність активу": attrs['criticality'],
        "Поточний стан (Зріз атаки)": attrs['status']
    })

df = pd.DataFrame(nodes_report)
strl.dataframe(df, use_container_width=True)