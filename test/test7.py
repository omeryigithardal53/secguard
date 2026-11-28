# multiline_injection.py – satırlara bölünmüş string birleştirme
from flask import Flask, request

app = Flask(__name__)

@app.route("/search")
def search():
    q = request.args.get("q", "")
    # Çok satırlı / parçalı birleştirme → bazı SAST’lar kaçırabilir
    base = "SELECT title, body FROM articles WHERE "
    cond1 = "title LIKE '%"
    cond2 = q
    cond3 = "%' OR body LIKE '%"
    cond4 = q
    cond5 = "%'"
    full_query = (
        base
        + cond1
        + cond2
        + cond3
        + cond4
        + cond5
    )
    # Burada execute edilirmiş gibi simüle
    return {"query": full_query}

if __name__ == "__main__":
    app.run(port=5003)
