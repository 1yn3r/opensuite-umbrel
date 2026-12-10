# Open Suite tren Umbrel Community App Store

Day la ban dong goi community khong chinh thuc. Java Swing duoc giu nguyen;
Xvfb + Openbox + x11vnc + noVNC/websockify cung cap mot desktop dung chung
trong trinh duyet. Khong phai giao dien web native, khong co phien rieng cho
tung nguoi dung. Chi kiem thu he thong ban so huu hoac duoc uy quyen.

## Cau truc

- `Dockerfile`: build bang JDK, engine va checksum da pin trong `tools/versions`.
- `deploy/umbrel/entrypoint.sh`: chay va giam sat desktop/application.
- `umbrel-app-store.yml`: store ID `opensuite`.
- `opensuite-desktop/`: app ID, manifest va Compose theo template Umbrel.
- `tools/prepare-umbrel-store.py`: xuat repo store doc lap voi image public.
- `.github/workflows/umbrel-container.yml`: build amd64/arm64 va publish GHCR.

Trong repo nguon, image `opensuite-umbrel:1.0.0` chi la ten build local, KHONG
phai image da publish. Khong add repo vao Umbrel truoc khi doi sang image public.

## 1. Build va smoke test tren Linux/Docker Desktop

Chay tai thu muc goc repo:

```sh
docker build -t opensuite-umbrel:1.0.0 .
docker volume create opensuite-umbrel-test
docker run -d --name opensuite-umbrel-test --shm-size=512m \
  -p 127.0.0.1:6080:6080 \
  -v opensuite-umbrel-test:/data opensuite-umbrel:1.0.0
docker logs opensuite-umbrel-test
docker inspect --format '{{.State.Health.Status}}' opensuite-umbrel-test
```

Mo `http://localhost:6080/vnc.html?autoconnect=true&resize=scale` tren chinh may
Docker. Cong local nay KHONG co dang nhap: chi bind loopback de smoke test,
khong doi thanh `0.0.0.0`. Tren Umbrel phai di qua app_proxy co xac thuc.
Kiem tra desktop hien, luu mot project trong `/data/projects`, restart container,
mo lai project va kiem tra settings van con. Khong can chay scan de test dong goi.

```sh
docker restart opensuite-umbrel-test
docker stop opensuite-umbrel-test
docker rm opensuite-umbrel-test
```

Volume test duoc giu lai. Chi xoa volume neu khong can du lieu nua.
Du tru it nhat 4 GB RAM cho thu nghiem; luong du lieu lon co the can nhieu hon.
Image dung Debian Chromium + chromedriver; can kiem tra browser tren thiet bi
that. Khong cap privileged, host networking hay Docker socket. Chromium sandbox
phu thuoc kernel/runtime; neu browser bi chan, kiem tra log, khong tat sandbox
hoac cap quyen dac biet mot cach tuy tien.

## 2. Publish image va tao community store

Upload toan bo ma nguon da sua vao GitHub repo cua ban, giu LICENSE va CREDITS.md
de nguoi dung lay duoc source tuong ung image. Trong Actions chay
**Umbrel container**, nhap version `1.0.0` (trung manifest). Workflow build
`linux/amd64,linux/arm64`, publish `ghcr.io/<owner>/<repo>-umbrel:1.0.0`, va tao
artifact **umbrel-community-store** voi image duoc pin theo digest.

Bat quyen Actions ghi Packages neu to chuc dang chan. Sau khi publish, doi
package GHCR sang **Public** va thu `docker pull` tu may khong dang nhap.
Workflow khong tu doi visibility va khong tu push commit vao store repo.

Co the dung repo nguon lam store: giai nen artifact, copy `umbrel-app-store.yml`
va `opensuite-desktop/` de cap nhat cac file tuong ung tai goc repo, commit/push.
Hoac copy toan bo artifact vao repo store public rieng. Neu dung repo rieng,
tao lai artifact voi URL repo rieng de cac truong support/submission/repo dung:

```sh
python3 tools/prepare-umbrel-store.py \
  --image ghcr.io/my-account/open-suite-umbrel:1.0.0 \
  --repository https://github.com/my-account/opensuite-store \
  --output dist/my-umbrel-store
```

Thay gia tri vi du bang image va URL that. Uu tien `image@sha256:<digest>` khi
phat hanh; output phai rong de tranh ghi de store cu. Repo store phai co
`umbrel-app-store.yml` ngay goc, khong nam trong mot thu muc boc ngoai.
Dat support URL ve repo ban duy tri; khong gui loi dong goi community cho upstream.

## 3. Add vao Umbrel

Trong giao dien Umbrel, mo App Store, tim muc quan ly Community App Stores /
Add Community App Store (ten menu tuy phien ban), dan URL HTTPS GitHub repo
store public cua ban, them store roi cai **Open Suite**. Khong can nop PR vao
official app store de dung community store.

Sau khi cai: mo app tu Umbrel, kiem tra dang nhap duoc yeu cau khi dung cua so
an danh, desktop/WebSocket hoat dong, du lieu van con sau restart va update.
Kiem thu ca amd64 va arm64 tren may that truoc khi cong bo ho tro chinh thuc.

## Du lieu va bao mat

- Mount `${APP_DATA_DIR}/data` vao `/data`, UID/GID `1000:1000`. Luu project
  trong `/data/projects`; file luu o ngoai `/data` se mat khi tao lai container.
- Backup toan bo thu muc data khi app da dung; du lieu co the chua cookie,
  token, CA private key, browser profile va noi dung request/response.
- Neu bao permission denied, kiem tra owner cua thu muc data tren host. Chi
  sua quyen thu muc data cua app, khong chmod 777 hay chown ca thu muc Umbrel.
- Compose khong publish cong container; app_proxy la diem truy cap.
  VNC chi nghe loopback; khong cong khai REST API, proxy interception hay engine API.
- Khong mo port-forward tu Internet. Nguoi truy cap desktop co the thao tac
  voi tat ca project va tai nguyen ma container truy cap duoc.
- Trinh duyet tren may ca nhan khong tu dong dung proxy ben trong container.
  Ban nay khong cung cap remote interception proxy.
- Truoc update: dung app, backup data va ghi lai image digest cu. Doi version
  manifest cung image; neu rollback, khoi phuc data tuong ung neu dinh dang da doi.

## Kiem tra

```sh
bash -n deploy/umbrel/entrypoint.sh
python3 tools/test-umbrel-store.py
```

`app_proxy` duoc Umbrel cung cap image/cau hinh khi cai app; Compose nay khong
chay doc lap neu khong co override. `docker compose config` can override image
cho app_proxy va bien APP_DATA_DIR khi validate ngoai Umbrel.

Tham khao: template chinh thuc `getumbrel/umbrel-community-app-store`, huong dan
`getumbrel/umbrel-apps`, va tai lieu `novnc/noVNC` tren GitHub.