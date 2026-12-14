package com.forensicacademy.recoverypro;

import android.graphics.Color;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CheckBox;
import android.widget.ImageView;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.recyclerview.widget.RecyclerView;

import com.bumptech.glide.Glide;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

public class ResultAdapter extends RecyclerView.Adapter<ResultAdapter.VH> {

    public interface Listener {
        void onToggle();

        void onDetail(RecoveredItem it);
    }

    private List<RecoveredItem> data = new ArrayList<>();
    private final Listener l;

    public ResultAdapter(Listener l) {
        this.l = l;
    }

    public void setData(List<RecoveredItem> d) {
        data = d;
        notifyDataSetChanged();
    }

    @NonNull
    @Override
    public VH onCreateViewHolder(@NonNull ViewGroup p, int t) {
        return new VH(LayoutInflater.from(p.getContext()).inflate(R.layout.item_result, p, false));
    }

    @Override
    public void onBindViewHolder(@NonNull VH h, int pos) {
        RecoveredItem it = data.get(pos);
        h.tvIcon.setText(it.category.icon);
        h.tvName.setText(it.name);
        h.tvPath.setText(it.isRecord() ? Fmt.cut(it.recordText, 160) : (it.path == null ? "" : it.path));
        StringBuilder meta = new StringBuilder();
        if (!it.isRecord()) meta.append(Fmt.size(it.size)).append("  •  ");
        if (it.modified > 0) meta.append(Fmt.date(it.modified)).append("  •  ");
        meta.append(it.source);
        h.tvMeta.setText(meta);
        h.tvConf.setText(it.confidence + "%");
        h.tvConf.setTextColor(it.confidence >= 80 ? Color.parseColor("#00E5A8")
                : it.confidence >= 60 ? Color.parseColor("#FFB020") : Color.parseColor("#FF5470"));
        h.cb.setChecked(it.selected);

        boolean thumb = !it.isRecord() && !it.isCarved() && it.mime != null
                && (it.mime.startsWith("image/") || it.mime.startsWith("video/"))
                && it.path != null && new File(it.path).canRead();
        if (thumb) {
            h.iv.setVisibility(View.VISIBLE);
            Glide.with(h.iv).load(new File(it.path)).override(160, 160).centerCrop().into(h.iv);
        } else {
            Glide.with(h.iv).clear(h.iv);
            h.iv.setVisibility(View.GONE);
        }
        h.itemView.setOnClickListener(v -> {
            it.selected = !it.selected;
            h.cb.setChecked(it.selected);
            l.onToggle();
        });
        h.itemView.setOnLongClickListener(v -> {
            l.onDetail(it);
            return true;
        });
    }

    @Override
    public int getItemCount() {
        return data.size();
    }

    static class VH extends RecyclerView.ViewHolder {
        final ImageView iv;
        final TextView tvIcon, tvName, tvPath, tvMeta, tvConf;
        final CheckBox cb;

        VH(View v) {
            super(v);
            iv = v.findViewById(R.id.iv);
            tvIcon = v.findViewById(R.id.tvIcon);
            tvName = v.findViewById(R.id.tvName);
            tvPath = v.findViewById(R.id.tvPath);
            tvMeta = v.findViewById(R.id.tvMeta);
            tvConf = v.findViewById(R.id.tvConf);
            cb = v.findViewById(R.id.cb);
        }
    }
}
